//! The ratchet's pure parts: the intersection, the definition pin, the
//! admin record, the seed record and what the render's items are.

use super::*;
use crate::compose::judge::{Judged, Origin};
use crate::proto::docker_ops::{FixedBindRule as Fixed, HostPathKind};
use serde_json::json;

fn bind(source: &str, rw: bool) -> Item {
    Item::Bind {
        source: source.into(),
        rw,
    }
}

fn net(name: &str) -> Item {
    Item::Network { name: name.into() }
}

fn cap(name: &str) -> Item {
    Item::Cap { name: name.into() }
}

fn set(items: &[Item]) -> BTreeSet<Item> {
    items.iter().cloned().collect()
}

fn none() -> BTreeSet<String> {
    BTreeSet::new()
}

/// The node's policy roots in these tests: `/srv`.
fn roots() -> HostRoots {
    HostRoots::new([crate::path::NormPath::parse("/srv").unwrap()])
}

/// A render of one service `web` with `items`, definition digest `digest`.
fn render(items: &[Item], digest: &str, builds: bool) -> Render {
    Render {
        project: BTreeSet::new(),
        services: BTreeMap::from([(
            "web".to_string(),
            RenderService {
                items: set(items),
                digest: digest.into(),
                builds,
            },
        )]),
        roots: roots(),
    }
}

/// A record of `web` holding `items`, pinned by `digest`.
fn record(items: &[Item], digest: Option<&str>) -> Record {
    let mut r = Record::new("app", BaselineOrigin::AdminRun);
    r.services.insert(
        "web".into(),
        ServiceRecord {
            definition_digest: digest.map(str::to_string),
            built: false,
            items: set(items),
        },
    );
    r
}

fn never(_: Option<&str>, _: &Item) -> bool {
    false
}

/// Every item of `new` is admitted by an item of `old`: the record only
/// narrows.
fn narrows(old: &Record, new: &Record) -> bool {
    let within =
        |o: &BTreeSet<Item>, n: &BTreeSet<Item>| n.iter().all(|i| o.iter().any(|h| covers(h, i)));
    within(&old.project_items, &new.project_items)
        && new.services.iter().all(|(s, n)| {
            old.services
                .get(s)
                .is_some_and(|o| within(&o.items, &n.items))
        })
}

/// The intersection keeps only what both hold, a writable bind the render
/// mounts read-only stays read-only, and a run of renders never grows the
/// record back.
#[test]
fn the_intersection_only_narrows() {
    let old = record(
        &[
            bind("/srv/a", true),
            net("lan"),
            cap("NET_RAW"),
            bind("/srv/b", false),
        ],
        None,
    );
    let r = render(
        &[
            bind("/srv/a", false),
            net("lan"),
            net("other"),
            cap("CAP_NET_RAW"),
        ],
        "d",
        false,
    );
    let n = narrow(&old, &r, &none(), &never);
    assert!(n.changed);
    assert_eq!(
        n.record.services["web"].items,
        set(&[bind("/srv/a", false), net("lan"), cap("CAP_NET_RAW")])
    );
    assert!(narrows(&old, &n.record));
    assert!(n.baseline.admits(Some("web"), &net("lan")));
    assert!(!n.baseline.admits(Some("web"), &net("other")));
    assert!(n.baseline.admits(Some("web"), &cap("net_raw")));

    // Asking for the writable bind (and the dropped one) again gets nothing
    // back: each later record is within the one before.
    let mut cur = n.record;
    for items in [
        vec![bind("/srv/a", true), bind("/srv/b", false), net("lan")],
        vec![net("lan")],
        vec![bind("/srv/a", false), net("lan"), cap("NET_RAW")],
    ] {
        let n = narrow(&cur, &render(&items, "d", false), &none(), &never);
        assert!(narrows(&cur, &n.record), "{items:?}");
        assert!(!n.baseline.admits(Some("web"), &bind("/srv/a", true)));
        assert!(!n.baseline.admits(Some("web"), &bind("/srv/b", false)));
        cur = n.record;
    }
    assert_eq!(cur.services["web"].items, set(&[net("lan")]));
}

/// A render that holds everything the record does changes nothing; one
/// that spells an item differently (a capability without `CAP_`) is written
/// back as the render spells it.
#[test]
fn an_unchanged_render_writes_nothing() {
    let old = record(&[net("lan"), cap("NET_RAW")], None);
    let n = narrow(
        &old,
        &render(&[net("lan"), cap("NET_RAW")], "d", false),
        &none(),
        &never,
    );
    assert!(!n.changed);
    assert_eq!(n.record, old);
    let n = narrow(
        &old,
        &render(&[net("lan"), cap("cap_net_raw")], "d", false),
        &none(),
        &never,
    );
    assert!(n.changed);
    assert!(narrows(&old, &n.record));
}

/// Project items intersect as a set of their own, and are admitted only as
/// project items.
#[test]
fn project_items_intersect_per_project() {
    let vlan = Item::NetworkDef {
        name: "app_lan".into(),
        driver: Some("macvlan".into()),
        opts: BTreeMap::from([("parent".to_string(), "eth0".to_string())]),
    };
    let inc = Item::Include {
        path: "/srv/shared.yml".into(),
    };
    let mut old = record(&[], None);
    old.project_items = set(&[vlan.clone(), inc.clone()]);
    let mut r = render(&[], "d", false);
    r.project = set(std::slice::from_ref(&vlan));
    let n = narrow(&old, &r, &none(), &never);
    assert_eq!(n.record.project_items, set(std::slice::from_ref(&vlan)));
    assert!(n.baseline.admits(None, &vlan));
    assert!(!n.baseline.admits(None, &inc));
    assert!(!n.baseline.admits(Some("web"), &vlan));
}

/// R2: an elevated item survives only while the service's definition digest
/// is the recorded one; any other item survives a changed definition.
#[test]
fn the_definition_pin_holds_elevated_items_only() {
    let old = record(&[Item::Privileged, net("lan")], Some("d1"));
    let same = narrow(
        &old,
        &render(&[Item::Privileged, net("lan")], "d1", false),
        &none(),
        &never,
    );
    assert!(!same.changed);
    assert!(same.baseline.admits(Some("web"), &Item::Privileged));

    let changed = narrow(
        &old,
        &render(&[Item::Privileged, net("lan")], "d2", false),
        &none(),
        &never,
    );
    assert!(changed.changed);
    assert!(!changed.baseline.admits(Some("web"), &Item::Privileged));
    assert!(changed.baseline.admits(Some("web"), &net("lan")));
    assert_eq!(changed.record.services["web"].items, set(&[net("lan")]));
    // The recorded digest is the admin's, whatever the tenant renders.
    assert_eq!(
        changed.record.services["web"].definition_digest.as_deref(),
        Some("d1")
    );
    // Once dropped it does not come back with the old definition.
    let back = narrow(
        &changed.record,
        &render(&[Item::Privileged, net("lan")], "d1", false),
        &none(),
        &never,
    );
    assert!(!back.baseline.admits(Some("web"), &Item::Privileged));

    // A record without a digest pins nothing it can hold.
    let unpinned = record(&[Item::Privileged], None);
    let n = narrow(
        &unpinned,
        &render(&[Item::Privileged], "d1", false),
        &none(),
        &never,
    );
    assert!(!n.baseline.admits(Some("web"), &Item::Privileged));
}

/// An allowance that names the elevated item keeps it in the record past a
/// changed definition, but only the allowance admits it then: the baseline
/// does not.
#[test]
fn an_allowance_naming_the_item_lifts_the_pin_in_the_record_only() {
    let old = record(&[Item::Privileged], Some("d1"));
    let names = |s: Option<&str>, i: &Item| s == Some("web") && *i == Item::Privileged;
    let n = narrow(
        &old,
        &render(&[Item::Privileged], "d2", false),
        &none(),
        &names,
    );
    assert!(!n.changed);
    assert_eq!(n.record.services["web"].items, set(&[Item::Privileged]));
    assert!(!n.baseline.admits(Some("web"), &Item::Privileged));
}

/// A service that builds its image never keeps an elevated item from the
/// baseline, even with the recorded digest.
#[test]
fn a_built_service_never_keeps_an_elevated_item() {
    let old = record(&[Item::Privileged, net("lan")], Some("d1"));
    let n = narrow(
        &old,
        &render(&[Item::Privileged, net("lan")], "d1", true),
        &none(),
        &never,
    );
    assert!(!n.baseline.admits(Some("web"), &Item::Privileged));
    assert!(n.baseline.admits(Some("web"), &net("lan")));
    assert_eq!(n.record.services["web"].items, set(&[net("lan")]));
}

/// A renamed service loses its items: the new name has none, and the old
/// entry is dropped unless the project still defines that service (behind
/// a profile this run did not enable).
#[test]
fn renaming_a_service_drops_its_items() {
    let old = record(&[net("lan")], None);
    let mut r = render(&[net("lan")], "d", false);
    let svc = r.services.remove("web").unwrap();
    r.services.insert("web2".into(), svc);
    let n = narrow(&old, &r, &BTreeSet::from(["web2".to_string()]), &never);
    assert!(n.changed);
    assert!(n.record.services.is_empty());
    assert!(!n.baseline.admits(Some("web2"), &net("lan")));

    let profiled = BTreeSet::from(["web".to_string(), "web2".to_string()]);
    let n = narrow(&old, &r, &profiled, &never);
    assert!(!n.changed);
    assert_eq!(n.record.services["web"].items, set(&[net("lan")]));
    assert!(!n.baseline.admits(Some("web2"), &net("lan")));
}

/// The digest ignores the image's tag and digest, and nothing else.
#[test]
fn the_definition_digest_ignores_only_the_image_tag_and_digest() {
    let base = json!({"image": "ghcr.io/x/vpn:1", "privileged": true, "command": ["run"],
                      "user": "0", "environment": {"A": "1"}});
    let d = definition_digest(&base);
    for same in [
        json!({"image": "ghcr.io/x/vpn:2", "privileged": true, "command": ["run"],
               "user": "0", "environment": {"A": "1"}}),
        json!({"image": format!("ghcr.io/x/vpn@sha256:{}", "a".repeat(64)), "privileged": true,
               "command": ["run"], "user": "0", "environment": {"A": "1"}}),
        json!({"environment": {"A": "1"}, "user": "0", "command": ["run"], "privileged": true,
               "image": "GHCR.IO/x/vpn"}),
    ] {
        assert_eq!(definition_digest(&same), d, "{same}");
    }
    for key in ["command", "entrypoint", "user", "environment", "image"] {
        let mut other = base.clone();
        other[key] = match key {
            "image" => json!("ghcr.io/x/other:1"),
            "environment" => json!({"A": "2"}),
            _ => json!(["sh"]),
        };
        assert_ne!(definition_digest(&other), d, "{key}");
    }
    assert!(d.starts_with("sha256:"));
}

/// An admin run records the render, pins each service with an elevated
/// item by its digest, keeps a service it did not render while the project
/// defines it, and replaces the project items.
#[test]
fn an_admin_record_replaces_the_record_with_the_render() {
    let mut old = record(&[net("old")], None);
    old.services.insert(
        "profiled".into(),
        ServiceRecord {
            items: set(&[net("p")]),
            ..ServiceRecord::default()
        },
    );
    old.services.insert(
        "gone".into(),
        ServiceRecord {
            items: set(&[net("g")]),
            ..ServiceRecord::default()
        },
    );
    old.project_items = set(&[Item::Include {
        path: "/x.yml".into(),
    }]);
    let mut r = render(&[Item::Privileged, net("lan")], "d1", false);
    r.services.insert(
        "db".into(),
        RenderService {
            items: set(&[net("lan")]),
            digest: "d2".into(),
            builds: true,
        },
    );
    r.services.insert(
        "plain".into(),
        RenderService {
            items: BTreeSet::new(),
            digest: "d3".into(),
            builds: false,
        },
    );
    let defined: BTreeSet<String> = ["web", "db", "plain", "profiled"]
        .map(str::to_string)
        .into();
    let a = admin_record("app", &r, Some(&old), &defined, None);
    assert_eq!(a.origin, BaselineOrigin::AdminRun);
    assert_eq!(a.version, RECORD_VERSION);
    assert!(a.project_items.is_empty());
    assert_eq!(
        a.services["web"].items,
        set(&[Item::Privileged, net("lan")])
    );
    assert_eq!(a.services["web"].definition_digest.as_deref(), Some("d1"));
    assert_eq!(a.services["db"].definition_digest, None);
    assert!(a.services["db"].built);
    assert!(!a.services.contains_key("plain"));
    assert_eq!(a.services["profiled"].items, set(&[net("p")]));
    assert!(!a.services.contains_key("gone"));
}

/// An admin run that deploys some services (`up web`, which also starts
/// what `web` depends on) records only theirs: a service it does not deploy
/// keeps its entry as recorded, so an item the owner was never asked about
/// (`db` gaining `privileged` by an edit nobody deployed) is not recorded,
/// nor its definition pinned. One with no entry gets none.
#[test]
fn an_admin_record_of_named_services_leaves_the_others_as_recorded() {
    let old = record(&[net("lan")], Some("d0"));
    let mut r = render(&[net("lan"), cap("NET_RAW")], "d1", false);
    r.services.insert(
        "db".into(),
        RenderService {
            items: set(&[Item::Privileged]),
            digest: "d2".into(),
            builds: false,
        },
    );
    r.project = set(&[net("proj")]);
    let defined: BTreeSet<String> = ["web", "db"].map(str::to_string).into();
    let web: BTreeSet<String> = ["web".to_string()].into();
    let a = admin_record("app", &r, Some(&old), &defined, Some(&web));
    assert_eq!(a.services["web"].items, set(&[net("lan"), cap("NET_RAW")]));
    assert!(!a.services.contains_key("db"), "db was not deployed");
    assert_eq!(a.project_items, set(&[net("proj")]));
    // Deploying db only keeps web as recorded, its digest included.
    let db: BTreeSet<String> = ["db".to_string()].into();
    let a = admin_record("app", &r, Some(&old), &defined, Some(&db));
    assert_eq!(a.services["web"], old.services["web"]);
    assert_eq!(a.services["db"].items, set(&[Item::Privileged]));
    assert_eq!(a.services["db"].definition_digest.as_deref(), Some("d2"));
    // The whole project records every service.
    let a = admin_record("app", &r, Some(&old), &defined, None);
    assert_eq!(a.services["db"].items, set(&[Item::Privileged]));
    assert_eq!(a.services["web"].definition_digest, None);
}

/// A seeded record holds no elevated item and pins no service (T1): an
/// elevated item reaches a baseline only by an admin run, so a tenant's
/// first run cannot pin the owner's privileged service to a definition of
/// its own. Whether the render builds a service is kept.
#[test]
fn a_seed_record_holds_no_elevated_item() {
    let seeded = BTreeMap::from([
        (
            "web".to_string(),
            set(&[Item::Privileged, net("lan"), bind("/etc", false)]),
        ),
        ("db".to_string(), set(&[net("lan"), bind("/srv/db", true)])),
        ("off".to_string(), set(&[Item::Privileged])),
        ("empty".to_string(), BTreeSet::new()),
    ]);
    let r = render(&[Item::Privileged, net("lan")], "d1", true);
    let s = seed_record("app", seeded, Some(&r), &roots());
    assert_eq!(s.origin, BaselineOrigin::Seed);
    assert!(s.project_items.is_empty());
    assert_eq!(s.services["web"].items, set(&[net("lan")]));
    assert!(s.services["web"].built);
    assert_eq!(
        s.services["db"].items,
        set(&[net("lan"), bind("/srv/db", true)])
    );
    assert!(s.services.values().all(|v| v.definition_digest.is_none()));
    assert!(!s.services.contains_key("off"));
    assert!(!s.services.contains_key("empty"));
    // The first tenant run after seeding is refused the privileged service,
    // whatever its definition.
    let n = narrow(&s, &r, &none(), &never);
    assert!(!n.baseline.admits(Some("web"), &Item::Privileged));
    assert!(n.baseline.admits(Some("web"), &net("lan")));
}

/// The pre-check's baseline holds every recorded item but the elevated.
#[test]
fn the_provisional_baseline_holds_no_elevated_item() {
    let mut r = record(&[Item::Privileged, bind("/srv/env", false)], Some("d"));
    r.project_items = set(&[Item::Include {
        path: "/x.yml".into(),
    }]);
    let b = Baseline::provisional(&r, &roots());
    assert!(!b.admits(Some("web"), &Item::Privileged));
    assert!(b.admits(Some("web"), &bind("/srv/env", false)));
    assert!(b.admits(
        None,
        &Item::Include {
            path: "/x.yml".into()
        }
    ));
}

/// What one baseline item admits.
#[test]
fn covers_matches_the_item_or_a_narrower_mount() {
    let vol = |rw| Item::Volume {
        name: "v".into(),
        rw,
    };
    let opt = |o: &str| Item::SecurityOpt { opt: o.into() };
    for (have, want, ok) in [
        (bind("/a", true), bind("/a", false), true),
        (bind("/a", false), bind("/a", true), false),
        (bind("/a", true), bind("/a/b", true), false),
        (vol(true), vol(false), true),
        (vol(false), vol(true), false),
        (cap("CAP_SYS_ADMIN"), cap("sys_admin"), true),
        (cap("NET_ADMIN"), cap("NET_RAW"), false),
        (opt("seccomp=unconfined"), opt("seccomp:unconfined"), true),
        (opt("label=disable"), opt("label:type:x"), false),
        (net("a"), net("a"), true),
        (net("a"), net("b"), false),
    ] {
        assert_eq!(covers(&have, &want), ok, "{have:?} {want:?}");
    }
}

/// The render's items are every out-of-scope finding on each entry's trail
/// and wide trail, per service and per project; every rendered service is
/// listed with its digest, and whether it builds.
#[test]
fn a_render_collects_the_out_of_scope_items() {
    let entry = |service: Option<&str>, trail: Vec<Class>| {
        Judged::with_trail(
            service.map(str::to_string),
            HostPathKind::Capability,
            "x".into(),
            false,
            trail,
            Some(vec![Class::out_of_scope(net("wide"), Fixed::NotAllowed)]),
            Origin::Content,
        )
    };
    let f = Findings::new(vec![
        entry(
            Some("web"),
            vec![
                Class::out_of_scope(Item::Privileged, Fixed::CapPrivileged),
                Class::InScope("project_local".into()),
            ],
        ),
        entry(
            None,
            vec![Class::out_of_scope(
                Item::Include {
                    path: "/i.yml".into(),
                },
                Fixed::OutsideProject,
            )],
        ),
        entry(Some("db"), vec![Class::Strict(Fixed::Symlink.into())]),
    ]);
    let rendered = json!({"services": {
        "web": {"image": "nginx:1", "privileged": true},
        "db": {"image": "postgres", "build": {"context": "."}},
        "idle": {"image": "busybox"}
    }})
    .to_string();
    let facts = BTreeMap::from([(
        "db".to_string(),
        ServiceFacts {
            build: true,
            ..ServiceFacts::default()
        },
    )]);
    let r = Render::new(&[&f], rendered.as_bytes(), &facts, roots()).unwrap();
    assert_eq!(
        r.services["web"].items,
        set(&[Item::Privileged, net("wide")])
    );
    assert_eq!(r.services["db"].items, set(&[net("wide")]));
    assert!(r.services["db"].builds);
    assert!(r.services["idle"].items.is_empty());
    assert_eq!(
        r.services["web"].digest,
        definition_digest(&json!({"image": "nginx:1", "privileged": true}))
    );
    assert_eq!(
        r.project,
        set(&[
            Item::Include {
                path: "/i.yml".into()
            },
            net("wide")
        ])
    );
    assert!(Render::new(&[&f], b"[]", &facts, roots()).is_err());
}

/// The record's serde shape: tagged items, the version, and nothing
/// unknown.
#[test]
fn a_record_reads_back_and_refuses_unknown_members() {
    let r = record(&[Item::Privileged, net("lan")], Some("sha256:x"));
    let v = serde_json::to_value(&r).unwrap();
    assert_eq!(v["version"], 1);
    assert_eq!(v["origin"], "admin_run");
    assert_eq!(
        v["services"]["web"]["items"],
        json!([{"kind": "network", "name": "lan"}, {"kind": "privileged"}])
    );
    assert_eq!(serde_json::from_value::<Record>(v.clone()).unwrap(), r);
    let mut extra = v;
    extra["more"] = json!(1);
    assert!(serde_json::from_value::<Record>(extra).is_err());
}

/// The view marks elevated items, and a preview carries no time.
#[test]
fn the_view_marks_elevated_items() {
    let r = record(&[Item::Privileged, net("lan")], Some("d"));
    let v = r.view(true, &roots());
    assert!(v.exists);
    assert!(v.updated.is_some());
    let items = &v.services["web"].items;
    assert_eq!(items.len(), 2);
    assert!(
        items
            .iter()
            .any(|i| i.item == Item::Privileged && i.elevated)
    );
    assert!(items.iter().any(|i| i.item == net("lan") && !i.elevated));
    assert_eq!(r.view(false, &roots()).updated, None);
}

/// `add_items` is a union by `covers`: an admitted item is skipped, a wider
/// one replaces the narrower, a capability spelled another way is the same;
/// an elevated item pins its service by the render's digest, a plain one
/// leaves the pin alone.
#[test]
fn add_items_unions_by_coverage_and_pins_elevated_items() {
    let mut r = record(
        &[bind("/srv/conf", false), cap("NET_RAW")],
        Some("sha256:old"),
    );
    let rd = render(&[], "sha256:new", false);
    let ro = bind("/srv/conf", false);
    let rw = bind("/srv/conf", true);
    let spelled = cap("cap_net_raw");
    let n = net("shared");
    assert_eq!(
        add_items(&mut r, &rd, &[(Some("web"), &ro), (Some("web"), &spelled)]),
        0
    );
    assert_eq!(add_items(&mut r, &rd, &[(Some("web"), &rw)]), 1);
    assert_eq!(add_items(&mut r, &rd, &[(Some("web"), &n)]), 1);
    assert_eq!(
        r.services["web"].items,
        set(&[rw.clone(), cap("NET_RAW"), n.clone()])
    );
    assert_eq!(
        r.services["web"].definition_digest.as_deref(),
        Some("sha256:old"),
        "a plain item leaves the pin"
    );
    assert_eq!(
        add_items(&mut r, &rd, &[(Some("web"), &Item::Privileged)]),
        1
    );
    assert_eq!(
        r.services["web"].definition_digest.as_deref(),
        Some("sha256:new")
    );
    let inc = Item::Include {
        path: "/srv/x.yml".into(),
    };
    assert_eq!(add_items(&mut r, &rd, &[(None, &inc), (None, &inc)]), 1);
    assert_eq!(r.project_items, set(&[inc]));
}

/// T5: `add_items` re-pins a service only when every elevated item it then
/// holds was approved now or is valid under the render's digest already.
/// An approval of one new elevated item never vouches for another whose pin
/// a changed definition broke.
#[test]
fn add_items_repins_only_what_was_approved() {
    let sys_admin = cap("SYS_ADMIN");
    // The definition changed: `privileged` no longer holds under "new".
    let mut r = record(&[Item::Privileged], Some("old"));
    let rd = render(&[Item::Privileged, sys_admin.clone()], "new", false);
    assert_eq!(add_items(&mut r, &rd, &[(Some("web"), &sys_admin)]), 1);
    assert_eq!(
        r.services["web"].definition_digest.as_deref(),
        Some("old"),
        "privileged was not approved under the new definition"
    );
    let n = narrow(&r, &rd, &none(), &never);
    assert!(!n.baseline.admits(Some("web"), &Item::Privileged));

    // Both approved: the new definition is pinned.
    let mut r = record(&[Item::Privileged], Some("old"));
    assert_eq!(
        add_items(
            &mut r,
            &rd,
            &[(Some("web"), &sys_admin), (Some("web"), &Item::Privileged)]
        ),
        1
    );
    assert_eq!(r.services["web"].definition_digest.as_deref(), Some("new"));

    // The pin holds already: the new item joins it.
    let mut r = record(&[Item::Privileged], Some("new"));
    assert_eq!(add_items(&mut r, &rd, &[(Some("web"), &sys_admin)]), 1);
    assert_eq!(r.services["web"].definition_digest.as_deref(), Some("new"));
    let n = narrow(&r, &rd, &none(), &never);
    assert!(n.baseline.admits(Some("web"), &Item::Privileged));
    assert!(n.baseline.admits(Some("web"), &sys_admin));
}

/// U1: an admin's statuses read the baseline without the definition pin:
/// a changed definition or a built service keeps its elevated items
/// established for the admin, as no tenant's run would.
#[test]
fn the_admin_baseline_ignores_the_definition_pin() {
    let old = record(&[Item::Privileged, net("lan")], Some("d1"));
    for rd in [
        render(&[Item::Privileged, net("lan")], "d2", false),
        render(&[Item::Privileged, net("lan")], "d1", true),
    ] {
        let b = admin_baseline(&old, &rd);
        assert!(b.admits(Some("web"), &Item::Privileged), "{rd:?}");
        assert!(b.admits(Some("web"), &net("lan")));
        assert!(
            !narrow(&old, &rd, &none(), &never)
                .baseline
                .admits(Some("web"), &Item::Privileged)
        );
    }
    // It still intersects: an item the render no longer holds is not in it.
    let b = admin_baseline(&old, &render(&[net("lan")], "d1", false));
    assert!(!b.admits(Some("web"), &Item::Privileged));
}

/// T3 through the ratchet: an item `elevated` widened to (a read-only
/// docker socket, a bind outside the roots, a host namespace) is held to
/// the definition pin; a bind inside the roots is not.
#[test]
fn widened_elevated_items_are_pinned() {
    let sock = bind("/run/docker.sock", false);
    let outside = bind("/mnt/media", false);
    let userns = Item::Namespace {
        namespace: crate::proto::role::NamespaceKind::Userns,
        target: "host".into(),
    };
    let inside = bind("/srv/media", false);
    let items = [
        sock.clone(),
        outside.clone(),
        userns.clone(),
        inside.clone(),
    ];
    let old = record(&items, Some("d1"));
    let n = narrow(&old, &render(&items, "d2", false), &none(), &never);
    for i in [&sock, &outside, &userns] {
        assert!(!n.baseline.admits(Some("web"), i), "{i:?}");
    }
    assert!(n.baseline.admits(Some("web"), &inside));
    let n = narrow(&old, &render(&items, "d1", false), &none(), &never);
    for i in [&sock, &outside, &userns, &inside] {
        assert!(n.baseline.admits(Some("web"), i), "{i:?}");
    }
}

/// A `network_mode: service:vpn` share whose chain ends at the host's
/// network is elevated as `network_mode: host` is (MED-2): a tenant that
/// swaps the service's image (a new definition) loses it, while the
/// unchanged definition keeps it.
#[test]
fn a_service_network_chain_to_the_host_is_pinned_by_the_definition() {
    let share = Item::HostNetwork {
        mode: "service:vpn".into(),
    };
    let old = record(std::slice::from_ref(&share), Some("d1"));
    let defined: BTreeSet<String> = ["web".to_string()].into();
    let same = narrow(
        &old,
        &render(std::slice::from_ref(&share), "d1", false),
        &defined,
        &never,
    );
    assert!(same.baseline.admits(Some("web"), &share));
    let swapped = narrow(
        &old,
        &render(std::slice::from_ref(&share), "d2", false),
        &defined,
        &never,
    );
    assert!(!swapped.baseline.admits(Some("web"), &share));
}
