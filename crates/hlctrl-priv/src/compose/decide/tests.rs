//! The deciders' structure, on hand-built findings: `Keep` is refused for
//! every caller before the role is looked at, an admin is admitted the rest,
//! and a tenant only what its allowance admits.

use std::collections::BTreeMap;

use super::*;
use crate::compose::hostfs::RealHostFs;
use crate::compose::judge::ImageFacts;
use crate::proto::docker_ops::{FixedBindRule as Fixed, HostPathKind};
use crate::proto::role::{
    Allowance, AllowanceFields, ImageRef, Mode, NetworkName, ProjectSet, Role, TenantRole,
    VolumeGrant, VolumeName,
};
use crate::proto::types::{ProjectName, ServiceName};

fn entry(path: &str, trail: Vec<Class>) -> Judged {
    Judged::with_trail(
        Some("web".into()),
        HostPathKind::Capability,
        path.into(),
        false,
        trail,
        None,
        Origin::Content,
    )
}

fn admin() -> Caller {
    Caller::of(&Role::Admin)
}

fn tenant(all: AllowanceFields) -> Caller {
    tenant_with(Allowance {
        all,
        ..Allowance::default()
    })
}

fn tenant_with(allowance: Allowance) -> Caller {
    Caller::of(&Role::Tenant(Box::new(TenantRole::new(
        ProjectSet::one(ProjectName::parse("app").unwrap()),
        allowance,
    ))))
}

/// `(path, verdict)` per report: `ok:<rule>` or the refused rule.
fn verdicts(findings: &Findings, caller: &Caller) -> Vec<(String, String)> {
    decide(findings, caller, &Baseline::empty(), &RealHostFs)
        .reports
        .into_iter()
        .map(|r| {
            let v = if r.allowed {
                format!("ok:{}", r.rule)
            } else {
                r.rule
            };
            (r.path, v)
        })
        .collect()
}

fn net(name: &str) -> Class {
    Class::out_of_scope(Item::Network { name: name.into() }, Fixed::UnownedNetwork)
}

fn mixed() -> Findings {
    Findings::new(vec![
        entry("io", vec![Class::Keep(Fixed::Io.into())]),
        entry("symlink", vec![Class::Strict(Fixed::Symlink.into())]),
        entry("network:lan", vec![net("lan")]),
        entry(
            "privileged",
            vec![Class::out_of_scope(Item::Privileged, Fixed::CapPrivileged)],
        ),
        entry("local", vec![Class::InScope("project_local".into())]),
    ])
}

/// Keep is refused for both roles; an admin is admitted everything else.
#[test]
fn keep_is_refused_for_every_caller_and_an_admin_is_admitted_the_rest() {
    let want = [
        ("io", "io"),
        ("symlink", "ok:admin"),
        ("network:lan", "ok:admin"),
        ("privileged", "ok:admin"),
        ("local", "ok:project_local"),
    ];
    let got = verdicts(&mixed(), &admin());
    let want: Vec<(String, String)> = want
        .iter()
        .map(|(a, b)| ((*a).to_string(), (*b).to_string()))
        .collect();
    assert_eq!(got, want);
}

/// A tenant with nothing is refused every out-of-scope item and every
/// strict finding; with an allowance, only the strict one.
#[test]
fn a_tenant_is_admitted_only_what_its_allowance_names() {
    let bare = verdicts(&mixed(), &tenant(AllowanceFields::default()));
    let rules: Vec<&str> = bare.iter().map(|(_, v)| v.as_str()).collect();
    assert_eq!(
        rules,
        [
            "io",
            "symlink",
            "unowned_network",
            "capability:privileged",
            "ok:project_local"
        ]
    );
    let wide = tenant(AllowanceFields {
        networks: vec![NetworkName::parse("lan").unwrap()],
        privileged: true,
        ..AllowanceFields::default()
    });
    let rules: Vec<String> = verdicts(&mixed(), &wide)
        .into_iter()
        .map(|(_, v)| v)
        .collect();
    assert_eq!(
        rules,
        [
            "io",
            "symlink",
            "ok:allowance:networks",
            "ok:allowance:privileged",
            "ok:project_local"
        ]
    );
}

/// A refused tenant item travels on the refusal, so the hint can name the
/// grant field; a Keep or Strict refusal carries none.
#[test]
fn a_tenant_refusal_carries_its_item() {
    let d = decide(
        &mixed(),
        &tenant(AllowanceFields::default()),
        &Baseline::empty(),
        &RealHostFs,
    );
    let items: Vec<Option<Item>> = d.refusals.iter().map(|v| v.item.clone()).collect();
    assert_eq!(
        items,
        [
            None,
            None,
            Some(Item::Network { name: "lan".into() }),
            Some(Item::Privileged)
        ]
    );
    let admin = decide(&mixed(), &admin(), &Baseline::empty(), &RealHostFs);
    assert_eq!(admin.refusals.len(), 1);
    assert_eq!(admin.refusals[0].item, None);
}

/// An `rw` grant admits a read-only mount; an `ro` grant does not admit a
/// writable one.
#[test]
fn rw_subsumes_ro() {
    let vol = |rw| {
        Findings::new(vec![entry(
            "data",
            vec![Class::out_of_scope(
                Item::Volume {
                    name: "data".into(),
                    rw,
                },
                Fixed::UnownedVolume,
            )],
        )])
    };
    let grant = |mode| {
        tenant(AllowanceFields {
            volumes: vec![VolumeGrant {
                name: VolumeName::parse("data").unwrap(),
                mode,
            }],
            ..AllowanceFields::default()
        })
    };
    let one = |f: &Findings, c: &Caller| verdicts(f, c).remove(0).1;
    assert_eq!(one(&vol(false), &grant(Mode::Rw)), "ok:allowance:volumes");
    assert_eq!(one(&vol(true), &grant(Mode::Rw)), "ok:allowance:volumes");
    assert_eq!(one(&vol(false), &grant(Mode::Ro)), "ok:allowance:volumes");
    assert_eq!(one(&vol(true), &grant(Mode::Ro)), "unowned_volume");
}

/// A service's own allowance entry adds to `all`, for that service only.
#[test]
fn a_service_entry_applies_to_its_service_only() {
    let allowance = Allowance {
        services: BTreeMap::from([(
            ServiceName::parse("web").unwrap(),
            AllowanceFields {
                privileged: true,
                ..AllowanceFields::default()
            },
        )]),
        ..Allowance::default()
    };
    let mut other = entry(
        "privileged",
        vec![Class::out_of_scope(Item::Privileged, Fixed::CapPrivileged)],
    );
    other.service = Some("db".into());
    let f = Findings::new(vec![
        entry(
            "privileged",
            vec![Class::out_of_scope(Item::Privileged, Fixed::CapPrivileged)],
        ),
        other,
    ]);
    let rules: Vec<String> = decide(&f, &tenant_with(allowance), &Baseline::empty(), &RealHostFs)
        .reports
        .into_iter()
        .map(|r| format!("{}:{}", r.service.unwrap(), r.allowed))
        .collect();
    assert_eq!(rules, ["web:true", "db:false"]);
}

/// An allowance `image` pin admits nothing for a service that runs another
/// image, builds, or runs an image that does not qualify.
#[test]
fn an_image_pin_gates_what_the_allowance_admits() {
    let caller = tenant(AllowanceFields {
        privileged: true,
        image: Some(ImageRef::parse("ghcr.io/x/vpn:1").unwrap()),
        ..AllowanceFields::default()
    });
    let facts = |named: &str, build: bool, qualifies: bool| {
        BTreeMap::from([(
            "web".to_string(),
            ImageFacts {
                named: Some(named.into()),
                build,
                qualifies,
            },
        )])
    };
    let one = |images| {
        let f = Findings::new(vec![entry(
            "privileged",
            vec![Class::out_of_scope(Item::Privileged, Fixed::CapPrivileged)],
        )])
        .with_images(images);
        verdicts(&f, &caller).remove(0).1
    };
    assert_eq!(
        one(facts("ghcr.io/x/vpn:1", false, true)),
        "ok:allowance:privileged"
    );
    assert_eq!(
        one(facts("ghcr.io/x/other:1", false, true)),
        "capability:image_mismatch"
    );
    assert_eq!(
        one(facts("ghcr.io/x/vpn:1", true, true)),
        "capability:image_mismatch"
    );
    assert_eq!(
        one(facts("ghcr.io/x/vpn:1", false, false)),
        "capability:image_unverified"
    );
    // An admin is held to no pin.
    let f = Findings::new(vec![entry(
        "privileged",
        vec![Class::out_of_scope(Item::Privileged, Fixed::CapPrivileged)],
    )])
    .with_images(facts("ghcr.io/x/other:1", true, false));
    assert_eq!(verdicts(&f, &admin()).remove(0).1, "ok:admin");
}

/// A trail is walked whole: an out-of-scope finding the allowance admits
/// does not hide a strict one behind it.
#[test]
fn a_strict_finding_behind_an_admitted_one_is_refused_for_a_tenant() {
    let f = Findings::new(vec![entry(
        "x",
        vec![net("lan"), Class::Strict(Fixed::NotRegularFile.into())],
    )]);
    let caller = tenant(AllowanceFields {
        networks: vec![NetworkName::parse("lan").unwrap()],
        ..AllowanceFields::default()
    });
    assert_eq!(verdicts(&f, &caller).remove(0).1, "not_regular_file");
    assert_eq!(verdicts(&f, &admin()).remove(0).1, "ok:admin");
}

/// The unverified-proxy note is reported only refused, beside a refused
/// mount of the same service: never for an admin.
#[test]
fn the_unverified_proxy_note_is_reported_beside_a_refused_mount_only() {
    let proxy = Judged::one(
        Some("web".into()),
        HostPathKind::Capability,
        "image:tecnativa/docker-socket-proxy".into(),
        false,
        Class::Strict(Fixed::SocketProxyUnverified.into()),
        Origin::UnverifiedProxy,
    );
    let mount = |rule: Class| {
        Judged::one(
            Some("web".into()),
            HostPathKind::VolumeBind,
            "/run/docker.sock".into(),
            true,
            rule,
            Origin::Content,
        )
    };
    let refused_mount = Class::out_of_scope(
        Item::Bind {
            source: "/run/docker.sock".into(),
            rw: false,
        },
        Fixed::NotAllowed,
    );
    let f = Findings::new(vec![mount(refused_mount.clone()), proxy.clone()]);
    let t = verdicts(&f, &tenant(AllowanceFields::default()));
    assert_eq!(t.len(), 2);
    assert_eq!(t[1].1, "socket_proxy_unverified");
    assert_eq!(verdicts(&f, &admin()).len(), 1);
    let f = Findings::new(vec![mount(Class::InScope("project_local".into())), proxy]);
    assert_eq!(verdicts(&f, &tenant(AllowanceFields::default())).len(), 1);
}
