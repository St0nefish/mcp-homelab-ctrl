//! The k3s reads against canned helpers: what each engine holds, and which
//! one a name means.

use hlctrl_priv::proto::docker_ops::{ContainerRow, DockerPs, LogsResult as HelperLogs};
use hlctrl_priv::proto::docker_ops::{EnvVar, PsFilter};
use hlctrl_priv::proto::kube_ops::{
    ContainerSpec, KubeStatsResult, PodContainer, PodEvent, WorkloadRef, WorkloadRow,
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
        assert_eq!(p.role, Role::Admin);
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
        let w = which(&h, &inv, &cfg, query, None).await.unwrap();
        assert_eq!(w.matches.len(), docker, "{query}");
        assert_eq!(labels(&w), k3s, "{query}");
    }
}

/// A node that is not declared k3s is never asked, and its results have no
/// new field.
#[tokio::test]
async fn a_docker_node_is_as_before() {
    let (h, inv, cfg) = (lab(), inventory(false), cfg());
    let w = which(&h, &inv, &cfg, "web", None).await.unwrap();
    assert_eq!(serde_json::to_value(&w).unwrap().get("kubernetes"), None);
    let mut s = crate::discovery::status(&h, &inv, &cfg, None, None, false)
        .await
        .unwrap();
    add_status(&h, &inv, &cfg, None, None, false, &mut s).await;
    assert_eq!(s.nodes[0].kubernetes, None);
    assert_eq!(
        read_target(&h, &inv, &cfg, "arm", None, None)
            .await
            .unwrap(),
        None
    );
    let e = read_target(&h, &inv, &cfg, "arm", None, Some(Engine::Kubernetes)).await;
    assert!(matches!(e, Err(HlError::InvalidInput { .. })));
    with_stats(&h, &inv, &cfg, "box4", SystemStatsResult::default()).await;
    assert!(h.methods().iter().all(|m| !m.as_str().starts_with("kube.")));
}

async fn status(h: &FakeHelper, match_name: Option<&str>, all: bool) -> NodeStatus {
    let (inv, cfg) = (inventory(true), cfg());
    let mut s = crate::discovery::status(h, &inv, &cfg, None, match_name, all)
        .await
        .unwrap();
    add_status(h, &inv, &cfg, None, match_name, all, &mut s).await;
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
    let w = which(&h, &inv, &cfg, "web", None).await.unwrap();
    assert_eq!(w.matches.len(), 1);
    assert!(w.notes[0].contains("no credential"), "{:?}", w.notes);
    // Nothing found while k3s was not searched is not "not found".
    assert!(which(&h, &inv, &cfg, "arm", None).await.is_err());
    assert!(
        read_target(&h, &inv, &cfg, "arm", None, None)
            .await
            .is_err()
    );
    assert_eq!(
        read_target(&h, &inv, &cfg, "web", None, None)
            .await
            .unwrap(),
        None
    );
}

#[tokio::test]
async fn a_read_resolves_to_one_container_or_says_why_not() {
    let (h, inv, cfg) = (lab(), inventory(true), cfg());
    let get = async |q: &str, e: Option<Engine>| {
        read_target(&h, &inv, &cfg, q, None, e)
            .await
            .map(|k| k.map(|k| k.qualified()))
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
        assert_eq!(candidates[0]["service"], "proxies/a-5-x/socket-proxy");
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

/// A plan that reads Loki cannot be answered for a pod.
#[tokio::test]
async fn a_loki_value_is_refused_for_a_pod() {
    let (h, inv, cfg) = (lab(), inventory(true), cfg());
    let plan = LogsPlan::parse(&cfg, &inv, &request(None, Some("x")), true).unwrap();
    let LogsPlan::Container(plan) = plan else {
        panic!()
    };
    let k = read_target(&h, &inv, &cfg, "arm", None, None)
        .await
        .unwrap()
        .unwrap();
    let e = logs_of(&h, &inv, &cfg, &k, &plan).await;
    assert!(matches!(e, Err(HlError::InvalidInput { .. })), "{e:?}");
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
    let v = inspect(&h, &inv, &cfg, CallerRole::Admin, "arm", None, None)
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
    let s = with_stats(&h, &inv, &cfg, "box4", SystemStatsResult::default()).await;
    let order: Vec<_> = s
        .kubernetes
        .iter()
        .flatten()
        .map(|c| c.pod.as_str())
        .collect();
    assert_eq!(order, ["big", "small", "none"]);
    h.on::<KubeStats, _>(|_| Err(HelperError::new(ErrorKind::Unavailable, "no metrics")));
    let s = with_stats(&h, &inv, &cfg, "box4", SystemStatsResult::default()).await;
    assert!(s.kubernetes_error.unwrap().contains("no metrics"));
}
