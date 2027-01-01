//! The k3s reads against canned helpers: what each engine holds, and which
//! one a name means.

use hlctrl_priv::proto::docker_ops::{ContainerRow, DockerPs, LogsResult as HelperLogs};
use hlctrl_priv::proto::docker_ops::{EnvVar, PsFilter};
use hlctrl_priv::proto::kube_ops::{
    ContainerSpec, KubeHostPath, KubeStatsResult, PodContainer, PodEvent, WorkloadRef, WorkloadRow,
};
use hlctrl_priv::proto::{ErrorKind, HelperError, Method};
use serde_json::json;

use super::*;
use crate::priv_client::testing::FakeHelper;
use crate::types::NodeStatus;

fn inventory(kubernetes: bool) -> Inventory {
    Inventory::from_str(&format!(
        "nodes:\n  box4:\n    ssh_host: box4\n    ssh_user: admin\n    kubernetes: {kubernetes}\n"
    ))
    .unwrap()
}

const ADMIN: Scope = Scope::Admin;

fn cfg() -> Config {
    Config::with_state_root("/data/homelab-state")
}

fn pod(ns: &str, name: &str, owner: Option<(&str, &str)>, containers: &[&str]) -> PodRow {
    PodRow {
        namespace: ns.into(),
        name: name.into(),
        workload: owner.map(|(kind, name)| WorkloadRef {
            kind: kind.into(),
            name: name.into(),
        }),
        phase: "Running".into(),
        status: "Running".into(),
        ready: true,
        created_at: String::new(),
        uid: format!("uid-{name}"),
        privileged: false,
        host_paths: vec![],
        containers: containers
            .iter()
            .map(|c| PodContainer {
                name: (*c).into(),
                image: format!("registry/{c}:latest"),
                init: *c == "setup",
                state: "running".into(),
                reason: String::new(),
                ready: true,
                restarts: 0,
                image_id: "web@sha256:d0".into(),
            })
            .collect(),
    }
}

fn workload(ns: &str, name: &str, desired: u32) -> WorkloadRow {
    WorkloadRow {
        namespace: ns.into(),
        kind: "Deployment".into(),
        name: name.into(),
        desired,
        ready: desired,
        uid: format!("uid-{name}"),
        settled: true,
        privileged: false,
        host_paths: vec![],
    }
}

/// Docker runs `web` and `both`; k3s runs `arm` (one pod, an init
/// container), `both`, `proxies/{a,b}`, a CI runner, and holds `off` at 0.
fn lab() -> FakeHelper {
    let h = FakeHelper::new();
    h.on::<DockerPs, _>(|p| {
        let row = |name: &str| ContainerRow {
            name: format!("{name}-1"),
            image: format!("{name}:latest"),
            state: "running".into(),
            project: Some(name.into()),
            service: Some(name.into()),
            id: "a".repeat(64),
            status: "Up".into(),
            working_dir: None,
            config_files: None,
            ports: vec![],
        };
        Ok(["web", "both"]
            .into_iter()
            .map(row)
            .filter(|r| match &p.filter {
                PsFilter::All => true,
                PsFilter::Project(n) => r.project.as_deref() == Some(n.as_str()),
                PsFilter::Service(n) => r.service.as_deref() == Some(n.as_str()),
                PsFilter::Name(n) => r.name == n.as_str(),
            })
            .collect())
    });
    h.on::<hlctrl_priv::proto::docker_ops::ComposeLocate, _>(|_| {
        Err(HelperError::new(ErrorKind::NotFound, "no such project"))
    });
    h.on::<KubeList, _>(|p| {
        assert_eq!(p.role, KubeRole::Admin);
        let d = |n| Some(("Deployment", n));
        Ok(KubeListResult {
            workloads: vec![
                workload("arm", "arm", 1),
                workload("both", "both", 1),
                workload("proxies", "a", 1),
                workload("proxies", "b", 1),
                workload("off", "off", 0),
            ],
            pods: vec![
                pod("arm", "arm-5-x", d("arm"), &["setup", "ripper"]),
                pod("both", "both-5-x", d("both"), &["both"]),
                pod("proxies", "a-5-x", d("a"), &["socket-proxy"]),
                pod("proxies", "b-5-x", d("b"), &["socket-proxy"]),
                pod("ci", "run-1", Some(("EphemeralRunner", "run")), &["runner"]),
                PodRow {
                    phase: "Succeeded".into(),
                    ..pod("ci", "done-1", None, &["job"])
                },
            ],
            truncated: false,
        })
    });
    h
}

fn labels(w: &WhichResult) -> Vec<String> {
    w.kubernetes
        .iter()
        .map(|m| format!("{}/{}", m.workload.namespace, m.workload.name))
        .collect()
}

#[tokio::test]
async fn which_finds_each_kind_of_name_apart_from_docker() {
    let (h, inv, cfg) = (lab(), inventory(true), cfg());
    for (query, docker, k3s) in [
        ("arm", 0, vec!["arm/arm"]),
        ("proxies", 0, vec!["proxies/a", "proxies/b"]),
        ("a", 0, vec!["proxies/a"]),
        ("b-5-x", 0, vec!["proxies/b"]),
        ("runner", 0, vec!["ci/run"]),
        ("proxies/b", 0, vec!["proxies/b"]),
        ("proxies/a-5-x", 0, vec!["proxies/a"]),
        ("off", 0, vec!["off/off"]),
        ("web", 1, vec![]),
        ("both", 1, vec!["both/both"]),
        // No exact name: a substring, on both engines.
        (
            "registry",
            0,
            vec![
                "arm/arm",
                "both/both",
                "ci/done-1",
                "ci/run",
                "proxies/a",
                "proxies/b",
            ],
        ),
        ("nothing", 0, vec![]),
    ] {
        let w = which(&h, &inv, &cfg, &ADMIN, query, None).await.unwrap();
        assert_eq!(w.matches.len(), docker, "{query}");
        assert_eq!(labels(&w), k3s, "{query}");
    }
}

/// A node that is not declared k3s is never asked, and its results have no
/// new field.
#[tokio::test]
async fn a_docker_node_is_as_before() {
    let (h, inv, cfg) = (lab(), inventory(false), cfg());
    let w = which(&h, &inv, &cfg, &ADMIN, "web", None).await.unwrap();
    assert_eq!(serde_json::to_value(&w).unwrap().get("kubernetes"), None);
    let mut s = crate::discovery::status(&h, &inv, &cfg, None, None, false)
        .await
        .unwrap();
    add_status(&h, &inv, &cfg, &ADMIN, None, None, false, &mut s).await;
    assert_eq!(s.nodes[0].kubernetes, None);
    assert_eq!(
        read_target(&h, &inv, &cfg, &ADMIN, "arm", None, None)
            .await
            .unwrap(),
        ReadTarget::default()
    );
    let e = read_target(
        &h,
        &inv,
        &cfg,
        &ADMIN,
        "arm",
        None,
        Some(Engine::Kubernetes),
    )
    .await;
    assert!(matches!(e, Err(HlError::InvalidInput { .. })));
    with_stats(&h, &inv, &cfg, &ADMIN, "box4", SystemStatsResult::default()).await;
    assert!(h.methods().iter().all(|m| !m.as_str().starts_with("kube.")));
}

async fn status(h: &FakeHelper, match_name: Option<&str>, all: bool) -> NodeStatus {
    let (inv, cfg) = (inventory(true), cfg());
    let mut s = crate::discovery::status(h, &inv, &cfg, None, match_name, all)
        .await
        .unwrap();
    add_status(h, &inv, &cfg, &ADMIN, None, match_name, all, &mut s).await;
    s.nodes.remove(0)
}

fn listed(n: &NodeStatus) -> Vec<&str> {
    n.kubernetes
        .iter()
        .flatten()
        .map(|w| w.name.as_str())
        .collect()
}

#[tokio::test]
async fn status_reports_both_engines() {
    let h = lab();
    let n = status(&h, None, false).await;
    assert_eq!(n.containers.as_ref().unwrap().len(), 2);
    assert_eq!(listed(&n), ["arm", "both", "run", "a", "b"]);
    let n = status(&h, None, true).await;
    assert_eq!(
        listed(&n),
        ["arm", "both", "done-1", "run", "off", "a", "b"]
    );
    let n = status(&h, Some("arm"), false).await;
    assert_eq!(listed(&n), ["arm"]);
}

/// k3s failing is said beside Docker's answer, which stands.
#[tokio::test]
async fn a_k3s_failure_does_not_hide_docker() {
    let h = lab();
    h.on::<KubeList, _>(|_| Err(HelperError::new(ErrorKind::Unavailable, "no credential")));
    let n = status(&h, None, false).await;
    assert!(n.reachable);
    assert_eq!(n.containers.unwrap().len(), 2);
    assert!(n.kubernetes_error.unwrap().contains("no credential"));

    let (inv, cfg) = (inventory(true), cfg());
    let w = which(&h, &inv, &cfg, &ADMIN, "web", None).await.unwrap();
    assert_eq!(w.matches.len(), 1);
    assert!(w.notes[0].contains("no credential"), "{:?}", w.notes);
    // Nothing found while k3s was not searched is not "not found".
    assert!(which(&h, &inv, &cfg, &ADMIN, "arm", None).await.is_err());
    assert!(
        read_target(&h, &inv, &cfg, &ADMIN, "arm", None, None)
            .await
            .is_err()
    );
    // Docker's answer stands, and says what it may hide.
    let t = read_target(&h, &inv, &cfg, &ADMIN, "web", None, None)
        .await
        .unwrap();
    assert_eq!(t.pod, None);
    assert!(t.notes[0].contains("no credential"), "{:?}", t.notes);
    // `engine` says which one is meant, so nothing is left to say.
    let t = read_target(&h, &inv, &cfg, &ADMIN, "web", None, Some(Engine::Docker)).await;
    assert_eq!(t.unwrap(), ReadTarget::default());
}

#[tokio::test]
async fn a_read_resolves_to_one_container_or_says_why_not() {
    let (h, inv, cfg) = (lab(), inventory(true), cfg());
    let get = async |q: &str, e: Option<Engine>| {
        read_target(&h, &inv, &cfg, &ADMIN, q, None, e)
            .await
            .map(|t| t.pod.map(|k| k.qualified()))
    };
    let found = |s: &str| Some(s.to_string());
    // The init container counts only when named.
    assert_eq!(get("arm", None).await.unwrap(), found("arm/arm-5-x/ripper"));
    assert_eq!(
        get("setup", None).await.unwrap(),
        found("arm/arm-5-x/setup")
    );
    assert_eq!(
        get("arm/arm/setup", None).await.unwrap(),
        found("arm/arm-5-x/setup")
    );
    assert_eq!(
        get("proxies/a", None).await.unwrap(),
        found("proxies/a-5-x/socket-proxy")
    );
    assert_eq!(get("web", None).await.unwrap(), None);
    assert_eq!(get("nothing", None).await.unwrap(), None);
    for q in ["proxies", "socket-proxy"] {
        let Err(HlError::Ambiguous { candidates, .. }) = get(q, None).await else {
            panic!("{q}");
        };
        assert_eq!(candidates[0]["service"], "proxies/a");
    }
    // Both engines have it: the caller chooses.
    let Err(HlError::Ambiguous { candidates, .. }) = get("both", None).await else {
        panic!();
    };
    assert_eq!(candidates[0]["engine"], "docker");
    assert_eq!(candidates[1]["engine"], "kubernetes");
    assert_eq!(get("both", Some(Engine::Docker)).await.unwrap(), None);
    assert_eq!(
        get("both", Some(Engine::Kubernetes)).await.unwrap(),
        found("both/both-5-x/both")
    );
    for q in ["off", "arm/nope", "arm/arm/nope"] {
        let e = get(q, Some(Engine::Kubernetes)).await;
        assert!(matches!(e, Err(HlError::NotFound { .. })), "{q}: {e:?}");
    }
}

fn request(since: Option<&'static str>, grep: Option<&'static str>) -> LogsRequest<'static> {
    LogsRequest {
        service: Some("arm"),
        tail: 7,
        since,
        grep,
        ..Default::default()
    }
}

#[tokio::test]
async fn logs_come_from_the_node() {
    let (h, inv, cfg) = (lab(), inventory(true), cfg());
    h.on_ctx::<KubeLogs, _>(|ctx, _| {
        ctx.write_output(1, b"one\n  two \n")?;
        Ok(HelperLogs {
            redactions: 1,
            ..Default::default()
        })
    });
    let r = logs(
        &h,
        &inv,
        &cfg,
        &ADMIN,
        CallerRole::Admin,
        None,
        &request(Some("10m"), None),
        None,
    )
    .await
    .unwrap();
    assert_eq!(r.lines, ["one", "  two "]);
    assert_eq!(r.source, LogsSource::Kubernetes);
    assert_eq!(r.service.as_deref(), Some("arm/arm-5-x/ripper"));
    assert_eq!(r.redactions, 1);
    assert_eq!(
        h.calls_of(Method::KubeLogs)[0].params,
        json!({"role": "admin", "namespace": "arm", "pod": "arm-5-x", "container": "ripper",
               "tail": 7, "since_seconds": 600})
    );
    assert!(h.calls_of(Method::DockerLogs).is_empty());
}

/// What kubectl said is the error, and `previous` reaches the helper.
#[tokio::test]
async fn a_failed_log_read_carries_what_kubectl_said() {
    let (h, inv, cfg) = (lab(), inventory(true), cfg());
    h.on_ctx::<KubeLogs, _>(|ctx, _| {
        ctx.write_output(1, b"a line of output\n")?;
        ctx.write_output(2, b"previous terminated container \"ripper\" not found\n")?;
        Err(HelperError::new(ErrorKind::CommandFailed, "k3s exited 1"))
    });
    let req = LogsRequest {
        previous: true,
        ..request(None, None)
    };
    let e = logs(&h, &inv, &cfg, &ADMIN, CallerRole::Admin, None, &req, None)
        .await
        .unwrap_err()
        .to_string();
    assert!(e.contains("k3s exited 1"), "{e}");
    assert!(e.contains("previous terminated container"), "{e}");
    assert!(!e.contains("a line of output"), "{e}");
    assert_eq!(h.calls_of(Method::KubeLogs)[0].params["previous"], true);

    // Docker keeps one log over its restarts, and Loki all of them.
    for req in [
        LogsRequest {
            service: Some("web"),
            ..req
        },
        LogsRequest {
            source: crate::logs::SourceArg::Loki,
            ..req
        },
    ] {
        let e = logs(&h, &inv, &cfg, &ADMIN, CallerRole::Admin, None, &req, None).await;
        assert!(matches!(e, Err(HlError::InvalidInput { .. })), "{e:?}");
    }
}

/// What only Loki serves is read there, by the labels the pods' collector
/// sets.
#[tokio::test]
async fn a_loki_value_reads_the_pods_lines_from_loki() {
    let (h, inv, cfg) = (lab(), inventory(true), cfg());
    let e = logs(
        &h,
        &inv,
        &cfg,
        &ADMIN,
        CallerRole::Admin,
        None,
        &request(None, Some("x")),
        None,
    )
    .await;
    assert!(matches!(e, Err(HlError::LokiUnavailable { .. })), "{e:?}");

    let fake = crate::loki::fake::FakeLoki::start().await;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let at = i128::try_from(now.as_nanos()).unwrap() - 1_000_000_000;
    fake.push(&[], &[(at, "an x"), (at + 1, "a y")]);
    let r = logs(
        &h,
        &inv,
        &cfg,
        &ADMIN,
        CallerRole::Admin,
        Some(&fake.loki()),
        &request(None, Some("x")),
        None,
    )
    .await
    .unwrap();
    assert_eq!(r.lines, ["an x"]);
    assert_eq!(r.source, LogsSource::Loki);
    assert_eq!(r.service.as_deref(), Some("arm/arm-5-x/ripper"));
    assert_eq!(r.notes, [LOKI_WORKLOAD]);
    assert_eq!(
        fake.requests()[0].params["query"],
        r#"{job="k3s",node="box4",project="arm",container="ripper",workload="arm"}"#
    );
}

/// A helper that lists `workloads` and `pods` on box4, and no container.
fn listing(workloads: Vec<WorkloadRow>, pods: Vec<PodRow>, truncated: bool) -> FakeHelper {
    let h = lab();
    h.on::<KubeList, _>(move |_| {
        Ok(KubeListResult {
            workloads: workloads.clone(),
            pods: pods.clone(),
            truncated,
        })
    });
    h
}

async fn target(h: &FakeHelper, q: &str) -> Result<String> {
    read_target(h, &inventory(true), &cfg(), &ADMIN, q, None, None)
        .await
        .map(|t| t.pod.expect("a pod").qualified())
}

/// A workload is what its name says even while it has no pod: its neighbour
/// in the namespace never answers for it.
#[tokio::test]
async fn a_workload_without_a_pod_is_not_its_neighbour() {
    let d = |n| Some(("Deployment", n));
    let neighbour = pod("arm", "ingest-5-x", d("ingest"), &["ingest"]);
    let h = listing(
        vec![workload("arm", "arm", 0), workload("arm", "ingest", 1)],
        vec![neighbour.clone()],
        false,
    );
    for q in ["arm", "arm/arm"] {
        let e = target(&h, q).await.unwrap_err();
        assert!(matches!(e, HlError::NotFound { .. }), "{q}: {e:?}");
        assert!(e.to_string().contains("scaled to zero"), "{e}");
    }
    assert_eq!(target(&h, "ingest").await.unwrap(), "arm/ingest-5-x/ingest");

    // Nothing is called `arm`: two workloads, and the one without a pod may
    // be the one that was meant.
    let h = listing(
        vec![workload("arm", "web", 0), workload("arm", "ingest", 1)],
        vec![neighbour],
        false,
    );
    let Err(HlError::Ambiguous { candidates, .. }) = target(&h, "arm").await else {
        panic!();
    };
    assert_eq!(candidates.len(), 2);
}

/// A workload of that name in another namespace is not hidden by the
/// namespace.
#[tokio::test]
async fn a_namespace_does_not_hide_a_workload() {
    let d = |n| Some(("Deployment", n));
    let h = listing(
        vec![workload("arm", "web", 1), workload("media", "arm", 1)],
        vec![
            pod("arm", "web-5-x", d("web"), &["web"]),
            pod("media", "arm-5-x", d("arm"), &["arm"]),
        ],
        false,
    );
    assert!(matches!(
        target(&h, "arm").await,
        Err(HlError::Ambiguous { .. })
    ));
    assert_eq!(target(&h, "media/arm").await.unwrap(), "media/arm-5-x/arm");
}

/// Pods that are over do not make the one that runs ambiguous.
#[tokio::test]
async fn an_evicted_pod_does_not_stand_in_the_way() {
    let d = Some(("Deployment", "arm"));
    let one = |name: &str, phase: &str, status: &str, at: &str| PodRow {
        phase: phase.into(),
        status: status.into(),
        created_at: at.into(),
        ..pod("arm", name, d, &["arm"])
    };
    let gone = [
        one("arm-5-a", "Failed", "Evicted", "2026-01-01T00:00:00Z"),
        one("arm-5-b", "Running", "Terminating", "2026-01-02T00:00:00Z"),
    ];
    let with = |more: Vec<PodRow>| {
        let pods = gone.iter().cloned().chain(more).collect();
        listing(vec![workload("arm", "arm", 1)], pods, false)
    };
    let h = with(vec![one(
        "arm-5-c",
        "Running",
        "Running",
        "2026-01-03T00:00:00Z",
    )]);
    assert_eq!(target(&h, "arm").await.unwrap(), "arm/arm-5-c/arm");
    // A pod named outright is that one.
    assert_eq!(target(&h, "arm/arm-5-a").await.unwrap(), "arm/arm-5-a/arm");
    // Only pods that are over: the newest.
    assert_eq!(
        target(&with(vec![]), "arm").await.unwrap(),
        "arm/arm-5-b/arm"
    );
    // Two that run are two.
    let h = with(vec![
        one("arm-5-c", "Running", "Running", ""),
        one("arm-5-d", "Pending", "Pending", ""),
    ]);
    assert!(matches!(
        target(&h, "arm").await,
        Err(HlError::Ambiguous { .. })
    ));
}

#[tokio::test]
async fn a_listing_cut_short_is_said() {
    let h = listing(vec![], vec![], true);
    let t = read_target(&h, &inventory(true), &cfg(), &ADMIN, "web", None, None)
        .await
        .unwrap();
    assert_eq!(t.pod, None);
    assert!(t.notes[0].contains(TRUNCATED), "{:?}", t.notes);
}

/// A path's users are found while none of them runs, and whichever way the
/// path lies to the mount.
#[tokio::test]
async fn a_path_names_the_workloads_that_mount_it() {
    let mounts = |path: &str, read_only| {
        vec![KubeHostPath {
            path: path.into(),
            read_only,
        }]
    };
    let d = |n| Some(("Deployment", n));
    let h = listing(
        vec![
            WorkloadRow {
                host_paths: mounts("/srv/media/", false),
                ..workload("arm", "arm", 0)
            },
            WorkloadRow {
                host_paths: mounts("/srv/other", false),
                ..workload("arm", "no", 1)
            },
        ],
        vec![PodRow {
            host_paths: mounts("/srv/media/in", true),
            ..pod("ci", "run-5-x", d("run"), &["run"])
        }],
        false,
    );
    let (inv, cfg) = (inventory(true), cfg());
    let get = async |paths: &[&str]| {
        path_users(&h, &inv, &cfg, &ADMIN, "box4", paths)
            .await
            .unwrap()
            .0
            .into_iter()
            .map(|b| (b.workload, b.relation, b.read_only))
            .collect::<Vec<_>>()
    };
    let (arm, run) = ("arm".to_string(), "run".to_string());
    assert_eq!(
        get(&["/srv/media"]).await,
        [
            (arm.clone(), Relation::Same, false),
            (run.clone(), Relation::Contains, true)
        ]
    );
    assert_eq!(
        get(&["/link", "/srv/media/in/x"]).await,
        [
            (arm, Relation::Inside, false),
            (run, Relation::Inside, true)
        ]
    );
    assert_eq!(get(&["/srv/med"]).await, []);
}

#[test]
fn since_becomes_whole_seconds_back_from_now() {
    let now = UNIX_EPOCH + std::time::Duration::from_secs(1_000_000);
    let get = |s: &str| since_seconds(LokiTime::parse("since", s).unwrap(), now).map(|s| s.get());
    assert_eq!(get("10m").unwrap(), 600);
    assert_eq!(get("1500ms").unwrap(), 2);
    assert_eq!(get("999000").unwrap(), 1000);
    assert!(get("1000100").is_err());
}

#[tokio::test]
async fn inspect_masks_what_looks_secret() {
    let (h, inv, cfg) = (lab(), inventory(true), cfg());
    h.on::<KubePod, _>(|p| {
        let var = |name: &str, value: &str, withheld| EnvVar {
            name: name.into(),
            value: value.into(),
            truncated: false,
            withheld,
        };
        Ok(PodDetail {
            pod: pod("arm", p.pod.as_str(), None, &["ripper"]),
            service_account: "default".into(),
            restart_policy: "Always".into(),
            host_network: false,
            pod_ip: String::new(),
            conditions: vec![],
            containers: vec![ContainerSpec {
                name: "ripper".into(),
                privileged: true,
                added_capabilities: vec![],
                env: vec![
                    var("TZ", "UTC", false),
                    var("DB_PASSWORD", "hunter22", false),
                    var("ODD", "", true),
                ],
                env_refs: vec![],
                mounts: vec![],
                requests: vec![],
                limits: vec![],
                last_exit: None,
            }],
            volumes: vec![],
            events: vec![PodEvent {
                kind: "Warning".into(),
                reason: "Failed".into(),
                message: "password=hunter22".into(),
                count: 1,
                last_seen: String::new(),
            }],
            events_error: None,
            redactions: 0,
            scrub_incomplete: false,
        })
    });
    let v = inspect(&h, &inv, &cfg, &ADMIN, CallerRole::Admin, "arm", None, None)
        .await
        .unwrap();
    assert_eq!(v["engine"], "kubernetes");
    assert_eq!(v["pod"]["name"], "arm-5-x");
    assert_eq!(v["containers"][0]["env"][0]["value"], "UTC");
    assert_eq!(v["env_masked"], 2);
    assert!(!v.to_string().contains("hunter22"), "{v}");
}

#[tokio::test]
async fn stats_are_added_largest_first_and_their_failure_is_a_field() {
    let (h, inv, cfg) = (lab(), inventory(true), cfg());
    h.on::<KubeStats, _>(|_| {
        let c = |pod: &str, memory_bytes| KubeContainerStats {
            namespace: "n".into(),
            pod: pod.into(),
            container: "c".into(),
            cpu_millicores: Some(1),
            memory_bytes,
        };
        Ok(KubeStatsResult {
            containers: vec![c("small", Some(1)), c("none", None), c("big", Some(9))],
        })
    });
    let s = with_stats(&h, &inv, &cfg, &ADMIN, "box4", SystemStatsResult::default()).await;
    let order: Vec<_> = s
        .kubernetes
        .iter()
        .flatten()
        .map(|c| c.pod.as_str())
        .collect();
    assert_eq!(order, ["big", "small", "none"]);
    h.on::<KubeStats, _>(|_| Err(HelperError::new(ErrorKind::Unavailable, "no metrics")));
    let s = with_stats(&h, &inv, &cfg, &ADMIN, "box4", SystemStatsResult::default()).await;
    assert!(s.kubernetes_error.unwrap().contains("no metrics"));
}

/// A helper that predates `kube.list` is not asked for it: what k3s runs is
/// an error to look at, and Docker's answer stands.
#[tokio::test]
async fn an_older_helper_is_said() {
    let h = lab();
    let mut digests = hlctrl_priv::proto::digest::op_digests().clone();
    digests.retain(|m, _| !m.starts_with("kube."));
    h.with_op_digests(digests);
    let n = status(&h, None, false).await;
    assert_eq!(n.containers.unwrap().len(), 2);
    assert!(n.kubernetes_error.unwrap().contains("kube.list"));
    let t = read_target(&h, &inventory(true), &cfg(), &ADMIN, "web", None, None)
        .await
        .unwrap();
    assert!(t.pod.is_none() && t.notes[0].contains("kube.list"), "{t:?}");
    assert!(h.calls_of(Method::KubeList).is_empty());
}

mod writes {
    use super::*;
    use crate::kube::write::{Cluster, ObjectRef, WorkloadKind, wait};

    fn listing(rows: Vec<WorkloadRow>) -> FakeHelper {
        let h = FakeHelper::new();
        h.on::<KubeList, _>(move |_| {
            Ok(KubeListResult {
                workloads: rows.clone(),
                pods: vec![],
                truncated: false,
            })
        });
        h
    }

    /// A change takes a full name, and one object or none.
    #[tokio::test]
    async fn a_change_names_one_workload() {
        let set = WorkloadRow {
            kind: "StatefulSet".into(),
            ..workload("media", "db", 1)
        };
        let h = listing(vec![
            workload("media", "web", 1),
            workload("media", "db", 1),
            set,
            workload("other", "only", 1),
        ]);
        let (inv, cfg) = (inventory(true), cfg());
        let c = Cluster {
            runner: &h,
            inv: &inv,
            cfg: &cfg,
            scope: &ADMIN,
        };
        let w = c.workload("media/web", None, None).await.unwrap();
        assert_eq!(w.label(), "Deployment media/web");
        for bad in ["web", "only", "media/", "media/web/web"] {
            let e = c.workload(bad, None, None).await.unwrap_err();
            assert!(matches!(e, HlError::InvalidInput { .. }), "{bad}: {e}");
        }
        let e = c.workload("media/only", None, None).await.unwrap_err();
        assert!(matches!(e, HlError::NotFound { .. }), "{e}");
        let e = c.workload("media/db", None, None).await.unwrap_err();
        assert!(matches!(e, HlError::Ambiguous { .. }), "{e}");
        let kind = Some(WorkloadKind::StatefulSet);
        let w = c.workload("media/db", kind, None).await.unwrap();
        assert_eq!(w.label(), "StatefulSet media/db");
    }

    /// One workload that is not there yet keeps the whole from being settled,
    /// and a node that cannot be asked is said, not taken for a failure.
    #[tokio::test]
    async fn an_outcome_is_of_every_workload() {
        let h = listing(vec![workload("media", "web", 1)]);
        let (inv, cfg) = (inventory(true), cfg());
        let c = Cluster {
            runner: &h,
            inv: &inv,
            cfg: &cfg,
            scope: &ADMIN,
        };
        let o = |name: &str| ObjectRef {
            kind: "Deployment".into(),
            namespace: "media".into(),
            name: name.into(),
        };
        let now = wait(Some(0)).unwrap();
        assert!(c.outcome("box4", &[o("web")], now).await.settled);
        let out = c.outcome("box4", &[o("web"), o("late")], now).await;
        assert!(!out.settled);
        assert_eq!(out.workloads.len(), 1);
        h.on::<KubeList, _>(|_| Err(HelperError::new(ErrorKind::Unavailable, "k3s is down")));
        let out = c.outcome("box4", &[o("web")], now).await;
        assert!(out.error.is_some_and(|e| e.contains("k3s is down")));
        assert!(wait(Some(301)).is_err());
    }

    /// A stopped workload is settled when its last pod is gone.
    #[tokio::test]
    async fn a_stop_waits_for_the_pods_to_go() {
        let h = FakeHelper::new();
        let list = |pods: Vec<PodRow>| {
            move |_| {
                Ok(KubeListResult {
                    workloads: vec![workload("media", "web", 0)],
                    pods: pods.clone(),
                    truncated: false,
                })
            }
        };
        let (inv, cfg) = (inventory(true), cfg());
        let c = Cluster {
            runner: &h,
            inv: &inv,
            cfg: &cfg,
            scope: &ADMIN,
        };
        let web = [ObjectRef {
            kind: "Deployment".into(),
            namespace: "media".into(),
            name: "web".into(),
        }];
        let now = wait(Some(0)).unwrap();
        let last = pod("media", "web-1", Some(("Deployment", "web")), &["web"]);
        h.on::<KubeList, _>(list(vec![last]));
        assert!(!c.outcome("box4", &web, now).await.settled);
        h.on::<KubeList, _>(list(vec![]));
        assert!(c.outcome("box4", &web, now).await.settled);
    }

    /// Only what has pods runs: a workload scaled to none is no conflict.
    #[tokio::test]
    async fn what_runs_as_a_project() {
        let h = listing(vec![
            workload("media", "web", 1),
            workload("media", "off", 0),
        ]);
        let (inv, cfg) = (inventory(true), cfg());
        let c = Cluster {
            runner: &h,
            inv: &inv,
            cfg: &cfg,
            scope: &ADMIN,
        };
        let on = c.running_as("box4", "web").await.unwrap();
        assert_eq!(on, ["Deployment media/web"]);
        assert!(c.running_as("box4", "off").await.unwrap().is_empty());
        assert!(c.running_as("box4", "none").await.unwrap().is_empty());
    }
}

/// A removal's preflight names the workloads that mount the path, one scaled
/// to zero too, says when k3s could not be asked, and asks no other node.
#[tokio::test]
async fn a_preflight_names_who_mounts_the_path() {
    let (inv, cfg) = (inventory(true), cfg());
    let h = FakeHelper::new();
    h.on::<KubeList, _>(|_| {
        Ok(KubeListResult {
            workloads: vec![WorkloadRow {
                host_paths: vec![KubeHostPath {
                    path: "/srv/data/media".into(),
                    read_only: false,
                }],
                ..workload("media", "off", 0)
            }],
            pods: vec![],
            truncated: false,
        })
    });
    let note = async |inv: &Inventory, path: &str| {
        let mut body = json!({});
        note_path_users(&h, inv, &cfg, &ADMIN, "box4", &[path], &mut body).await;
        body
    };
    let body = note(&inv, "/srv/data").await;
    assert_eq!(
        path_users_lines(&body),
        ["k3s Deployment media/off mounts /srv/data/media"]
    );
    // Of a dataset, its mountpoint; what cannot be listed is said.
    use hlctrl_priv::proto::zfs_ops::{Dataset, ZfsList};
    let of_dataset = async || {
        let (ds, mut body) = (
            serde_json::from_value::<Dataset>(json!("tank/data")),
            json!({}),
        );
        note_dataset_users(&h, &inv, &cfg, &ADMIN, "box4", &ds.unwrap(), &mut body).await;
        body
    };
    h.on::<ZfsList, _>(|p| {
        let row = json!({"name": p.root, "mountpoint": "/srv/data"});
        Ok(serde_json::from_value(json!({"rows": [row], "hidden": 0})).unwrap())
    });
    assert_eq!(of_dataset().await, body);
    h.on::<ZfsList, _>(|_| Err(HelperError::new(ErrorKind::Internal, "zfs died")));
    let unread = of_dataset().await;
    assert!(
        unread["kubernetes_note"]
            .as_str()
            .unwrap()
            .contains("zfs died")
    );
    assert_eq!(note(&inv, "/srv/other").await, json!({}));
    assert_eq!(note(&inventory(false), "/srv/data").await, json!({}));
    h.on::<KubeList, _>(|_| Err(HelperError::new(ErrorKind::Unavailable, "k3s is down")));
    let body = note(&inv, "/srv/data").await;
    assert!(path_users_lines(&body)[0].contains("k3s is down"), "{body}");
}
