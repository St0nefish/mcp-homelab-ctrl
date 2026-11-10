//! Seeding from `docker inspect` fixtures, as `BASELINE_FORMAT` renders them.

use super::*;
use crate::compose::hostfs::RealHostFs;
use crate::docker::parse::container_baselines;
use serde_json::json;

fn id(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}

/// One inspect row; `over` replaces fields of a plain container of service
/// `web` in project `app`.
fn row(over: serde_json::Value) -> String {
    let mut v = json!({
        "id": id('a'), "name": "/app-web-1", "running": true, "privileged": false, "cap_add": null,
        "network_mode": "app_default", "pid_mode": "", "ipc_mode": "private",
        "uts_mode": "", "cgroupns_mode": "private", "userns_mode": "",
        "security_opt": null, "devices": null, "device_cgroup_rules": null,
        "log_config": {"Type": "json-file", "Config": {"max-size": "10m"}},
        "group_add": null, "mounts": [], "networks": {"app_default": {"IPAddress": "172.18.0.2"}},
        "labels": {"com.docker.compose.project": "app", "com.docker.compose.service": "web",
                   "com.docker.compose.oneoff": "False"}
    });
    for (k, val) in over.as_object().unwrap() {
        v[k] = val.clone();
    }
    v.to_string() + "\n"
}

fn seeded(rows: &[String]) -> BTreeMap<String, BTreeSet<Item>> {
    let bytes = rows.concat();
    let containers = container_baselines(bytes.as_bytes()).unwrap();
    let names = BTreeMap::from([(id('d'), "vpn-1".to_string())]);
    seed("app", &containers, &names, &RealHostFs)
}

/// Every field seeding reads becomes its item, a shared namespace named by
/// the container's name; the confining security options and local log
/// drivers are no items.
#[test]
fn a_container_seeds_every_item_it_shows() {
    let got = seeded(&[row(json!({
        "privileged": true,
        "cap_add": ["CAP_NET_ADMIN", "SYS_ADMIN"],
        "network_mode": format!("container:{}", id('d')),
        "pid_mode": "host", "uts_mode": "host", "cgroupns_mode": "host",
        "userns_mode": "host", "ipc_mode": "container:other-1",
        "security_opt": ["label=disable", "no-new-privileges:true", "seccomp=unconfined"],
        "devices": [{"PathOnHost": "/dev/null", "PathInContainer": "/dev/x",
                     "CgroupPermissions": "rwm"}],
        "device_cgroup_rules": ["c 1:3 rwm"],
        "log_config": {"Type": "syslog", "Config": {"syslog-address": "udp://x:514"}},
        "group_add": ["998"],
        "mounts": [
            {"Type": "bind", "Source": "/etc/hostname", "Destination": "/h", "RW": false},
            {"Type": "bind", "Source": "/srv/hlctrl-seed-absent/docker.sock", "Destination": "/s", "RW": true},
            {"Type": "volume", "Name": "shared", "Source": "/var/lib/docker/volumes/shared/_data",
             "Destination": "/v", "RW": true},
            {"Type": "tmpfs", "Source": "", "Destination": "/t", "RW": true}
        ],
        "networks": {"net-traefik": {}, "app_default": {}}
    }))]);
    let ns = |namespace, target: &str| Item::Namespace {
        namespace,
        target: target.into(),
    };
    let want: BTreeSet<Item> = [
        Item::Privileged,
        Item::Cap {
            name: "CAP_NET_ADMIN".into(),
        },
        Item::Cap {
            name: "SYS_ADMIN".into(),
        },
        Item::HostNetwork {
            mode: "container:vpn-1".into(),
        },
        ns(NamespaceKind::Pid, "host"),
        ns(NamespaceKind::Ipc, "container:other-1"),
        ns(NamespaceKind::Uts, "host"),
        ns(NamespaceKind::Cgroup, "host"),
        ns(NamespaceKind::Userns, "host"),
        Item::SecurityOpt {
            opt: "label=disable".into(),
        },
        Item::SecurityOpt {
            opt: "seccomp=unconfined".into(),
        },
        Item::Device {
            name: "/dev/null".into(),
        },
        Item::DeviceCgroupRule {
            rule: "c 1:3 rwm".into(),
        },
        Item::LogDriver {
            driver: Some("syslog".into()),
            options: Vec::new(),
        },
        Item::LogDriver {
            driver: None,
            options: vec!["syslog-address".into()],
        },
        Item::GroupAdd {
            group: "998".into(),
        },
        Item::Bind {
            source: "/etc/hostname".into(),
            rw: false,
        },
        Item::Bind {
            source: "/srv/hlctrl-seed-absent/docker.sock".into(),
            rw: true,
        },
        Item::Volume {
            name: "shared".into(),
            rw: true,
        },
        Item::Network {
            name: "app_default".into(),
        },
        Item::Network {
            name: "net-traefik".into(),
        },
    ]
    .into();
    assert_eq!(got.keys().collect::<Vec<_>>(), ["web"]);
    assert_eq!(got["web"], want);
}

/// A plain container seeds only its network and its log option keys; the
/// private namespaces and the local log driver are none.
#[test]
fn a_plain_container_seeds_little() {
    let got = seeded(&[row(json!({}))]);
    assert_eq!(
        got["web"],
        [
            Item::Network {
                name: "app_default".into()
            },
            Item::LogDriver {
                driver: None,
                options: vec!["max-size".into()]
            },
        ]
        .into()
    );
}

/// Replicas of one service add up; a one-off container, another project's
/// and a container without a service label are not seeded.
#[test]
fn containers_group_by_service_and_others_are_skipped() {
    let label = |project: &str, service: Option<&str>, oneoff: &str| {
        let mut l = json!({"com.docker.compose.project": project,
                           "com.docker.compose.oneoff": oneoff});
        if let Some(s) = service {
            l["com.docker.compose.service"] = json!(s);
        }
        l
    };
    let got = seeded(&[
        row(json!({"cap_add": ["NET_ADMIN"]})),
        row(json!({"id": id('b'), "cap_add": ["NET_RAW"]})),
        row(json!({"privileged": true, "labels": label("app", Some("web"), "True")})),
        row(json!({"privileged": true, "labels": label("other", Some("web"), "False")})),
        row(json!({"privileged": true, "labels": label("app", None, "False")})),
        row(json!({"group_add": ["video"], "labels": label("app", Some("db"), "False")})),
    ]);
    assert_eq!(got.keys().collect::<Vec<_>>(), ["db", "web"]);
    assert!(got["web"].contains(&Item::Cap {
        name: "NET_ADMIN".into()
    }));
    assert!(got["web"].contains(&Item::Cap {
        name: "NET_RAW".into()
    }));
    assert!(!got["web"].contains(&Item::Privileged));
    assert!(got["db"].contains(&Item::GroupAdd {
        group: "video".into()
    }));
}

/// Only a running container is the status quo: a stopped one (or a row
/// that does not say it runs) seeds nothing.
#[test]
fn a_stopped_container_seeds_nothing() {
    let got = seeded(&[
        row(json!({"running": false, "cap_add": ["NET_ADMIN"]})),
        row(json!({"id": id('b'), "group_add": ["video"]})),
    ]);
    assert_eq!(
        got["web"],
        BTreeSet::from([
            Item::GroupAdd {
                group: "video".into()
            },
            Item::Network {
                name: "app_default".into()
            },
            Item::LogDriver {
                driver: None,
                options: vec!["max-size".into()]
            },
        ])
    );
    let mut v: serde_json::Value = serde_json::from_str(row(json!({})).trim()).unwrap();
    v.as_object_mut().unwrap().remove("running");
    assert!(seeded(&[v.to_string() + "\n"]).is_empty());
}

/// The parser takes the row the fixed template renders, `null` lists
/// included, and refuses a row that is not one.
#[test]
fn the_inspect_rows_parse() {
    let c = container_baselines(row(json!({})).as_bytes()).unwrap();
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].project.as_deref(), Some("app"));
    assert_eq!(c[0].service.as_deref(), Some("web"));
    assert!(!c[0].oneoff);
    assert!(c[0].cap_add.is_empty());
    assert!(container_baselines(b"{\"name\":\"x\"}\n").is_err());
    assert!(container_baselines(b"not json\n").is_err());
}
