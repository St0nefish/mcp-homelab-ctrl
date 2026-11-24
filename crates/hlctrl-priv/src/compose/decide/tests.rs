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
                own_tree: false,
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

/// A host-path entry of service `web` (resolved to `path` both ways), with
/// `trail` and the wide trail `wide`.
fn mount(
    kind: HostPathKind,
    path: &str,
    read_only: bool,
    trail: Vec<Class>,
    wide: Option<Vec<Class>>,
) -> Judged {
    mount_in(kind, path, read_only, trail, wide, false)
}

/// [`mount`], `own_tree` saying whether the judge placed it in the
/// project's own tree.
fn mount_in(
    kind: HostPathKind,
    path: &str,
    read_only: bool,
    trail: Vec<Class>,
    wide: Option<Vec<Class>>,
    own_tree: bool,
) -> Judged {
    use crate::compose::extract::HostPath;
    use crate::path::NormPath;
    let hp = HostPath {
        service: Some("web".into()),
        kind,
        path: path.into(),
        base: None,
        read_only,
        raw: false,
        optional: false,
        interp: None,
    };
    let p = NormPath::parse(path).unwrap();
    Judged::with_trail(
        Some("web".into()),
        kind,
        path.into(),
        read_only,
        trail,
        wide,
        Origin::Bind {
            hp,
            resolved: Some((p.clone(), p)),
            own_tree,
        },
    )
}

/// A trusted tenant ([`Allowance::trusted`]) holding `all`.
fn trusted(all: AllowanceFields) -> Caller {
    tenant_with(Allowance {
        trusted: true,
        ..Allowance::from_parts(all, [])
    })
}

/// The trusted mode lifts the tree-placement rules on a host path the
/// judge placed in the project's own tree (`ok:trusted`), and nothing else:
/// not the same rules on a path outside it, not a secret check, a rule 8
/// finding, another project's directory or a `Strict` one on an in-tree
/// path, and no item that names no path. Each refusal keeps the lift it has without the flag.
#[test]
fn the_trusted_mode_lifts_only_tree_placement_on_own_tree_paths() {
    let bind = |rw| Item::Bind {
        source: "/srv/app".into(),
        rw,
    };
    // Each entry its own path: reports keep one per (service, kind, path).
    let own = |path: &str, trail: Vec<Class>| {
        mount_in(HostPathKind::VolumeBind, path, true, trail, None, true)
    };
    let findings = Findings::new(vec![
        // A mount of the directory itself: what the flag lifts.
        own(
            "/srv/app",
            vec![
                Class::out_of_scope(bind(false), Fixed::ProjectDir),
                Class::out_of_scope(bind(false), Fixed::NotAllowed),
            ],
        ),
        // The same rules on a path outside the tree.
        mount(
            HostPathKind::VolumeBind,
            "/etc",
            true,
            vec![Class::out_of_scope(
                Item::Bind {
                    source: "/etc".into(),
                    rw: false,
                },
                Fixed::NotAllowed,
            )],
            None,
        ),
        // In the tree, but what else it carries is a floor.
        own(
            "/srv/app/a",
            vec![
                Class::out_of_scope(bind(false), Fixed::ProjectDir),
                Class::out_of_scope(bind(false), Fixed::SecretDir),
            ],
        ),
        own(
            "/srv/app/b",
            vec![
                Class::out_of_scope(bind(true), Fixed::ProjectDir),
                Class::out_of_scope(bind(true), Fixed::WritableContainsComposeFile),
            ],
        ),
        own("/srv/app/link", vec![Class::Strict(Fixed::Symlink.into())]),
        own(
            "/srv/app/run",
            vec![Class::out_of_scope(
                bind(false),
                BindRule::Floor(crate::floor::FloorRule::RunSecrets),
            )],
        ),
        // Another project's directory, wherever the judge places it.
        own(
            "/srv/app/other",
            vec![Class::out_of_scope(bind(false), Fixed::OtherProject)],
        ),
        // Items that name no path.
        entry(
            "privileged",
            vec![Class::out_of_scope(Item::Privileged, Fixed::CapPrivileged)],
        ),
        entry(
            "cap_add:SYS_ADMIN",
            vec![Class::out_of_scope(
                Item::Cap {
                    name: "SYS_ADMIN".into(),
                },
                Fixed::CapAdd,
            )],
        ),
        entry("network:lan", vec![net("lan")]),
    ]);
    let on = trusted(AllowanceFields::default());
    let off = tenant(AllowanceFields::default());
    let got = |c: &Caller| -> Vec<String> {
        verdicts(&findings, c).into_iter().map(|(_, v)| v).collect()
    };
    assert_eq!(
        got(&on),
        [
            "ok:trusted",
            "not_allowed",
            "floor:secret_dir",
            "writable_contains_compose_file",
            "symlink",
            "floor:run_secrets",
            "floor:other_project",
            "capability:privileged",
            "capability:cap_add",
            "unowned_network",
        ]
    );
    // Off by default: the first is refused, the rest as with the flag.
    let mut want_off = got(&on);
    want_off[0] = "floor:project_dir".into();
    // The directory's second mount is refused at its first rule without
    // the flag.
    want_off[2] = "floor:project_dir".into();
    want_off[3] = "floor:project_dir".into();
    assert_eq!(got(&off), want_off);
    // Every refusal the flag leaves standing keeps its lift; the floors say
    // `floor`.
    let l = lifts(&findings, &on);
    assert_eq!(
        l,
        lifted(&[
            ("not_allowed", "allowance:binds"),
            ("floor:secret_dir", "floor"),
            ("writable_contains_compose_file", "floor"),
            ("symlink", "floor"),
            ("floor:run_secrets", "baseline"),
            ("floor:other_project", "allowance:binds"),
            ("capability:privileged", "allowance:privileged"),
            ("capability:cap_add", "allowance:cap_add"),
            ("unowned_network", "allowance:networks"),
        ])
    );
    // A field the allowance holds still admits under its own name.
    let with_net = trusted(AllowanceFields {
        networks: vec![NetworkName::parse("lan").unwrap()],
        ..AllowanceFields::default()
    });
    assert_eq!(
        verdicts(&findings, &with_net).last().unwrap().1,
        "ok:allowance:networks"
    );
    // An admin is admitted every one of them, with or without the flag.
    assert!(
        verdicts(&findings, &admin())
            .iter()
            .all(|(_, v)| v == "ok:admin")
    );
}

/// The rule and `lift` of each refusal of `findings` decided for `caller`,
/// with no baseline.
fn lifts(findings: &Findings, caller: &Caller) -> Vec<(String, Option<String>)> {
    decide(findings, caller, &Baseline::empty(), &RealHostFs)
        .refusals
        .into_iter()
        .map(|v| (v.rule, v.lift))
        .collect()
}

fn lifted(pairs: &[(&str, &str)]) -> Vec<(String, Option<String>)> {
    pairs
        .iter()
        .map(|(r, l)| ((*r).to_string(), Some((*l).to_string())))
        .collect()
}

/// A tenant's refusal says what would lift it: `floor` for a Keep or Strict
/// finding, `allowance:<field>` for an item a field names, whatever the
/// allowance lists. An admin's refusal carries none.
#[test]
fn a_tenant_refusal_is_floor_or_names_the_allowance_field() {
    assert_eq!(
        lifts(&mixed(), &tenant(AllowanceFields::default())),
        lifted(&[
            ("io", "floor"),
            ("symlink", "floor"),
            ("unowned_network", "allowance:networks"),
            ("capability:privileged", "allowance:privileged"),
        ])
    );
    assert_eq!(lifts(&mixed(), &admin()), [("io".to_string(), None)]);
}

/// A host path: a bind is `allowance:binds`, a device `allowance:devices`,
/// a read-only mount of docker's image state `allowance:bind_classes`; the
/// host's `/run/secrets` only the baseline lifts; a writable mount of the
/// project's compose file nothing does.
#[test]
fn a_host_path_refusal_names_what_would_lift_it() {
    use crate::floor::FloorRule;
    let bind = |p: &str, rw| Item::Bind {
        source: p.into(),
        rw,
    };
    let media = "/srv/media";
    let state = "/var/lib/docker/system/image/x";
    let f = Findings::new(vec![
        mount(
            HostPathKind::VolumeBind,
            media,
            true,
            vec![Class::out_of_scope(bind(media, false), Fixed::NotAllowed)],
            None,
        ),
        mount(
            HostPathKind::Device,
            "/dev/dri",
            false,
            vec![Class::out_of_scope(
                bind("/dev/dri", true),
                Fixed::NotAllowed,
            )],
            None,
        ),
        mount(
            HostPathKind::VolumeBind,
            state,
            true,
            vec![Class::out_of_scope(
                bind(state, false),
                BindRule::Floor(FloorRule::DockerSystem),
            )],
            None,
        ),
        mount(
            HostPathKind::VolumeBind,
            "/run/secrets",
            true,
            vec![Class::out_of_scope(
                bind("/run/secrets", false),
                BindRule::Floor(FloorRule::RunSecrets),
            )],
            None,
        ),
        mount(
            HostPathKind::VolumeBind,
            "/srv/app/compose.yaml",
            false,
            vec![Class::out_of_scope(
                bind("/srv/app/compose.yaml", true),
                Fixed::ProjectFile,
            )],
            None,
        ),
    ]);
    assert_eq!(
        lifts(&f, &tenant(AllowanceFields::default())),
        lifted(&[
            ("not_allowed", "allowance:binds"),
            ("not_allowed", "allowance:devices"),
            ("floor:docker_system", "allowance:bind_classes"),
            ("floor:run_secrets", "baseline"),
            ("floor:project_file", "floor"),
        ])
    );
}

/// A secret check on a mount with a wide trail is lifted by `secret_mounts`
/// on the entry whose `binds` admits it, whether or not `binds` already
/// lists the path; an entry of another service granting both says
/// `listed`; with no wide trail it is `floor`.
#[test]
fn a_secret_check_is_secret_mounts_listed_or_floor() {
    use crate::proto::role::{AbsPath, BindGrant};
    let pool = "/srv/pool";
    let bind = || Item::Bind {
        source: pool.into(),
        rw: false,
    };
    let secret = |wide| {
        Findings::new(vec![mount(
            HostPathKind::VolumeBind,
            pool,
            true,
            vec![Class::out_of_scope(bind(), Fixed::SecretDir)],
            wide,
        )])
    };
    let wide = || Some(vec![Class::out_of_scope(bind(), Fixed::NotAllowed)]);
    let none = tenant(AllowanceFields::default());
    assert_eq!(
        lifts(&secret(wide()), &none),
        lifted(&[("floor:secret_dir", "allowance:secret_mounts")])
    );
    let binds = || {
        vec![BindGrant {
            source: AbsPath::parse(pool).unwrap(),
            mode: Mode::Ro,
        }]
    };
    let listing = tenant(AllowanceFields {
        binds: binds(),
        ..AllowanceFields::default()
    });
    assert_eq!(
        lifts(&secret(wide()), &listing),
        lifted(&[("floor:secret_dir", "allowance:secret_mounts")])
    );
    let for_db = tenant_with(Allowance::from_parts(
        AllowanceFields::default(),
        BTreeMap::from([(
            ServiceName::parse("db").unwrap(),
            AllowanceFields {
                binds: binds(),
                secret_mounts: true,
                ..AllowanceFields::default()
            },
        )]),
    ));
    assert_eq!(
        lifts(&secret(wide()), &for_db),
        lifted(&[("floor:secret_dir", "listed")])
    );
    assert_eq!(
        lifts(&secret(None), &none),
        lifted(&[("floor:secret_dir", "floor")])
    );
}

/// An item an entry of the role lists under the field that would admit it,
/// for another service, is `listed`; the same item listed nowhere names the
/// field.
#[test]
fn an_item_listed_for_another_service_is_listed() {
    let lan = || Findings::new(vec![entry("network:lan", vec![net("lan")])]);
    let for_db = tenant_with(Allowance::from_parts(
        AllowanceFields::default(),
        BTreeMap::from([(
            ServiceName::parse("db").unwrap(),
            AllowanceFields {
                networks: vec![NetworkName::parse("lan").unwrap()],
                ..AllowanceFields::default()
            },
        )]),
    ));
    assert_eq!(
        lifts(&lan(), &for_db),
        lifted(&[("unowned_network", "listed")])
    );
    assert_eq!(
        lifts(&lan(), &tenant(AllowanceFields::default())),
        lifted(&[("unowned_network", "allowance:networks")])
    );
}

/// An item no allowance field names (an unknown key, another container's
/// mounts) only the baseline lifts.
#[test]
fn an_item_no_field_names_is_lifted_by_the_baseline_only() {
    let f = Findings::new(vec![
        entry(
            "x-key",
            vec![Class::out_of_scope(
                Item::UnknownKey {
                    path: "x-key".into(),
                    value: "1".into(),
                },
                Fixed::UnjudgedKey,
            )],
        ),
        entry(
            "container:other",
            vec![Class::out_of_scope(
                Item::ContainerRef {
                    name: "other".into(),
                },
                Fixed::ContainerRef,
            )],
        ),
    ]);
    assert_eq!(
        lifts(&f, &tenant(AllowanceFields::default())),
        lifted(&[("unjudged_key", "baseline"), ("container_ref", "baseline")])
    );
}
