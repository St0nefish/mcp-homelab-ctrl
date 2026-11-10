//! The deciders' structure, on hand-built findings: `Keep` is refused for
//! every caller before the role is looked at, an admin is admitted the rest,
//! and a tenant only what its allowance admits.

use std::collections::BTreeMap;

use super::*;
use crate::compose::hostfs::RealHostFs;
use crate::proto::docker_ops::{FixedBindRule as Fixed, HostPathKind};
use crate::proto::role::{
    Allowance, AllowanceFields, CapName, Mode, NetworkName, ProjectSet, Role, TenantRole,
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
    tenant_with(Allowance::from_parts(all, []))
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
    let allowance = Allowance::from_parts(
        AllowanceFields::default(),
        BTreeMap::from([(
            ServiceName::parse("web").unwrap(),
            AllowanceFields {
                privileged: true,
                ..AllowanceFields::default()
            },
        )]),
    );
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

/// Each allowance entry applies to its services, whatever image they run:
/// the `all` entry and the service's own entry both admit their items, and
/// the report's item status reads the same.
#[test]
fn each_allowance_entry_applies_to_its_services() {
    let cap = || {
        entry(
            "cap_add:NET_ADMIN",
            vec![Class::out_of_scope(
                Item::Cap {
                    name: "NET_ADMIN".into(),
                },
                Fixed::CapAdd,
            )],
        )
    };
    let lan = || entry("network:lan", vec![net("lan")]);
    let both = || entry("both", vec![net("lan"), cap().trail()[0].clone()]);
    let caller = tenant_with(Allowance::from_parts(
        AllowanceFields {
            cap_add: vec![CapName::parse("NET_ADMIN").unwrap()],
            ..AllowanceFields::default()
        },
        BTreeMap::from([(
            ServiceName::parse("web").unwrap(),
            AllowanceFields {
                networks: vec![NetworkName::parse("lan").unwrap()],
                ..AllowanceFields::default()
            },
        )]),
    ));
    let f = Findings::new(vec![cap(), lan(), both()]);
    let got: Vec<String> = verdicts(&f, &caller).into_iter().map(|(_, v)| v).collect();
    assert_eq!(
        got,
        [
            "ok:allowance:cap_add",
            "ok:allowance:networks",
            "ok:allowance:networks"
        ]
    );
    let t = match &caller {
        Caller::Tenant(t) => t,
        Caller::Admin => unreachable!(),
    };
    let j = cap();
    let Class::OutOfScope { item, rule } = &j.trail()[0] else {
        unreachable!()
    };
    assert_eq!(
        tenant::field_for(t, &j, rule, item, &RealHostFs),
        Some("cap_add")
    );
}

/// `secret_mounts` widens only a bind its own entry grants: one entry's
/// `secret_mounts` with another entry's `binds` lifts no secret check, and
/// an entry granting both lifts it.
#[test]
fn secret_mounts_widen_only_their_own_entrys_binds() {
    use crate::compose::extract::HostPath;
    use crate::path::NormPath;
    use crate::proto::role::{AbsPath, BindGrant};

    let pool = "/srv/pool";
    let bind = || Item::Bind {
        source: pool.into(),
        rw: false,
    };
    let mount = || {
        let hp = HostPath {
            service: Some("web".into()),
            kind: HostPathKind::VolumeBind,
            path: pool.into(),
            base: None,
            read_only: true,
            raw: false,
            optional: false,
            interp: None,
        };
        let p = NormPath::parse(pool).unwrap();
        Judged::with_trail(
            Some("web".into()),
            HostPathKind::VolumeBind,
            pool.into(),
            true,
            vec![Class::out_of_scope(bind(), Fixed::SecretDir)],
            Some(vec![Class::out_of_scope(bind(), Fixed::NotAllowed)]),
            Origin::Bind {
                hp,
                resolved: Some((p.clone(), p)),
            },
        )
    };
    let binds = || {
        vec![BindGrant {
            source: AbsPath::parse(pool).unwrap(),
            mode: Mode::Ro,
        }]
    };
    let web = |f: AllowanceFields| BTreeMap::from([(ServiceName::parse("web").unwrap(), f)]);
    let one = |allowance: Allowance| {
        let f = Findings::new(vec![mount()]);
        verdicts(&f, &tenant_with(allowance)).remove(0).1
    };
    // Split across entries, either way round: refused.
    assert_eq!(
        one(Allowance::from_parts(
            AllowanceFields {
                binds: binds(),
                ..AllowanceFields::default()
            },
            web(AllowanceFields {
                secret_mounts: true,
                ..AllowanceFields::default()
            })
        )),
        "floor:secret_dir"
    );
    assert_eq!(
        one(Allowance::from_parts(
            AllowanceFields {
                secret_mounts: true,
                ..AllowanceFields::default()
            },
            web(AllowanceFields {
                binds: binds(),
                ..AllowanceFields::default()
            })
        )),
        "floor:secret_dir"
    );
    // One entry granting both: admitted.
    assert_eq!(
        one(Allowance::from_parts(
            AllowanceFields::default(),
            web(AllowanceFields {
                binds: binds(),
                secret_mounts: true,
                ..AllowanceFields::default()
            })
        )),
        "ok:allowance:binds"
    );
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

/// `(path, verdict)` per report, decided with `baseline`.
fn verdicts_with(findings: &Findings, caller: &Caller, baseline: &Baseline) -> Vec<String> {
    decide(findings, caller, baseline, &RealHostFs)
        .reports
        .into_iter()
        .map(|r| {
            if r.allowed {
                format!("{}:ok:{}", r.path, r.rule)
            } else {
                format!("{}:{}", r.path, r.rule)
            }
        })
        .collect()
}

fn web_baseline(items: &[Item]) -> Baseline {
    Baseline::of(
        Default::default(),
        BTreeMap::from([("web".to_string(), items.iter().cloned().collect())]),
    )
}

/// A tenant keeps what the baseline holds for the service, reported
/// `baseline`; it holds nothing for another service, and Strict and Keep
/// findings stay refused whatever it holds. An admin's verdicts do not read
/// it.
#[test]
fn a_tenant_keeps_what_the_baseline_holds() {
    let b = web_baseline(&[Item::Network { name: "lan".into() }, Item::Privileged]);
    let t = tenant(AllowanceFields::default());
    assert_eq!(
        verdicts_with(&mixed(), &t, &b),
        [
            "io:io",
            "symlink:symlink",
            "network:lan:ok:baseline",
            "privileged:ok:baseline",
            "local:ok:project_local",
        ]
    );
    let mut other = entry("network:lan", vec![net("lan")]);
    other.service = Some("db".into());
    let f = Findings::new(vec![other]);
    assert_eq!(verdicts_with(&f, &t, &b), ["network:lan:unowned_network"]);
    assert_eq!(
        verdicts_with(&mixed(), &admin(), &b),
        verdicts_with(&mixed(), &admin(), &Baseline::empty())
    );
}

/// What the baseline admits and what the allowance admits both hold
/// whatever image the service runs: no rule reads it.
#[test]
fn a_baseline_item_and_an_allowance_item_hold_for_any_image() {
    let caller = tenant(AllowanceFields {
        cap_add: vec![crate::proto::role::CapName::parse("NET_RAW").unwrap()],
        ..AllowanceFields::default()
    });
    let cap = |n: &str| Class::out_of_scope(Item::Cap { name: n.into() }, Fixed::CapAdd);
    let f = Findings::new(vec![
        entry(
            "privileged",
            vec![Class::out_of_scope(Item::Privileged, Fixed::CapPrivileged)],
        ),
        entry("cap_add:NET_RAW", vec![cap("NET_RAW")]),
        entry("both", vec![net("lan"), cap("NET_RAW")]),
    ]);
    let b = web_baseline(&[Item::Privileged, Item::Network { name: "lan".into() }]);
    assert_eq!(
        verdicts_with(&f, &caller, &b),
        [
            "privileged:ok:baseline",
            "cap_add:NET_RAW:ok:allowance:cap_add",
            "both:ok:allowance:cap_add",
        ]
    );
}

/// A writable bind in the baseline admits the read-only mount of the same
/// source, not the other way round.
#[test]
fn a_baseline_bind_admits_a_narrower_mount() {
    let bind = |rw| Item::Bind {
        source: "/srv/media".into(),
        rw,
    };
    let f = |rw| {
        Findings::new(vec![entry(
            "/srv/media",
            vec![Class::out_of_scope(bind(rw), Fixed::NotAllowed)],
        )])
    };
    let t = tenant(AllowanceFields::default());
    assert_eq!(
        verdicts_with(&f(false), &t, &web_baseline(&[bind(true)])),
        ["/srv/media:ok:baseline"]
    );
    assert_eq!(
        verdicts_with(&f(true), &t, &web_baseline(&[bind(false)])),
        ["/srv/media:not_allowed"]
    );
}

/// The R2 lift: an allowance names an item by the field that admits it, and
/// a bind by a `binds` entry covering its source in a mode that admits it.
#[test]
fn the_allowance_names_an_item_by_its_field() {
    let role = |all: AllowanceFields| {
        TenantRole::new(
            ProjectSet::one(ProjectName::parse("app").unwrap()),
            Allowance::from_parts(all, []),
        )
    };
    let t = role(AllowanceFields {
        privileged: true,
        binds: vec![crate::proto::role::BindGrant {
            source: crate::proto::role::AbsPath::parse("/run").unwrap(),
            mode: Mode::Ro,
        }],
        ..AllowanceFields::default()
    });
    let sock = |rw| Item::Bind {
        source: "/run/docker.sock".into(),
        rw,
    };
    assert!(allowance_names(&t, Some("web"), &Item::Privileged));
    assert!(allowance_names(&t, Some("web"), &sock(false)));
    assert!(!allowance_names(&t, Some("web"), &sock(true)));
    assert!(!allowance_names(
        &t,
        Some("web"),
        &Item::Cap {
            name: "SYS_ADMIN".into()
        }
    ));
    let none = role(AllowanceFields::default());
    assert!(!allowance_names(&none, Some("web"), &Item::Privileged));
}
