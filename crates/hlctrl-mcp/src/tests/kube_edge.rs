//! The k3s side of the read tools at the MCP edge: an operator sees it, and
//! a grant never does, whatever its rules name.

use hlctrl_core::priv_client::testing::FakeHelper;
use hlctrl_priv::proto::docker_ops::{ComposeLocate, DockerPs, LogsResult as HelperLogs};
use hlctrl_priv::proto::error::{ErrorKind, HelperError};
use hlctrl_priv::proto::kube_ops::{
    KubeList, KubeListResult, KubeLogs, KubeStats, KubeStatsResult, PodContainer, PodRow,
    WorkloadRef, WorkloadRow,
};
use hlctrl_priv::proto::system_ops::{SystemStats, SystemStatsResult};

use super::*;

/// box4 runs no container, and k3s workload `arm` in the namespace `arm`.
fn lab(tmp: &std::path::Path) -> (HomelabServer, FakeHelper) {
    std::fs::create_dir_all(tmp.join("inventory")).unwrap();
    std::fs::write(
        tmp.join("inventory/nodes.yaml"),
        "nodes:\n  box4:\n    ssh_host: box4\n    ssh_user: admin\n    kubernetes: true\n",
    )
    .unwrap();
    let h = FakeHelper::new();
    h.on::<DockerPs, _>(|_| Ok(vec![]));
    h.on::<ComposeLocate, _>(|_| Err(HelperError::new(ErrorKind::NotFound, "none")));
    h.on::<SystemStats, _>(|_| Ok(SystemStatsResult::default()));
    h.on::<KubeStats, _>(|_| Ok(KubeStatsResult::default()));
    h.on_ctx::<KubeLogs, _>(|ctx, _| {
        ctx.write_output(1, b"ripping\n")?;
        Ok(HelperLogs::default())
    });
    h.on::<KubeList, _>(|_| {
        Ok(KubeListResult {
            workloads: vec![WorkloadRow {
                uid: "u-1".into(),
                settled: true,
                privileged: false,
                namespace: "arm".into(),
                kind: "Deployment".into(),
                name: "arm".into(),
                desired: 1,
                host_paths: vec![],
                ready: 1,
            }],
            pods: vec![PodRow {
                uid: "u-2".into(),
                privileged: false,
                namespace: "arm".into(),
                name: "arm-5-x".into(),
                workload: Some(WorkloadRef {
                    kind: "Deployment".into(),
                    name: "arm".into(),
                }),
                phase: "Running".into(),
                status: "Running".into(),
                ready: true,
                created_at: String::new(),
                host_paths: vec![],
                containers: vec![PodContainer {
                    name: "arm".into(),
                    image: "arm:latest".into(),
                    init: false,
                    state: "running".into(),
                    reason: String::new(),
                    ready: true,
                    restarts: 0,
                    image_id: "web@sha256:d0".into(),
                }],
            }],
            truncated: false,
        })
    });
    (test_server(tmp, Arc::new(h.clone())), h)
}

fn args<T: serde::de::DeserializeOwned>(v: Value) -> Parameters<T> {
    Parameters(serde_json::from_value(v).expect("tool arguments"))
}

fn kube_calls(h: &FakeHelper) -> usize {
    h.methods()
        .iter()
        .filter(|m| m.as_str().starts_with("kube."))
        .count()
}

#[tokio::test]
async fn an_operator_reads_k3s_and_the_audit_row_names_the_pod() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, _h) = lab(tmp.path());
    let Json(out) = server.homelab_which(args(json!({"service": "arm"}))).await;
    assert_eq!(out.0["matches"], json!([]), "{}", out.0);
    assert_eq!(out.0["kubernetes"][0]["node"], "box4");
    assert_eq!(out.0["kubernetes"][0]["pods"][0]["name"], "arm-5-x");

    let Json(out) = server.homelab_status(args(json!({}))).await;
    assert_eq!(out.0["nodes"][0]["kubernetes"][0]["ready"], 1, "{}", out.0);

    let Json(out) = server
        .homelab_node_stats(args(json!({"node": "box4"})))
        .await;
    assert_eq!(out.0["kubernetes"], json!([]), "{}", out.0);

    let (Json(out), notes) =
        audit::collect(server.homelab_logs(args(json!({"service": "arm"})))).await;
    assert_eq!(out.0["lines"], json!(["ripping"]), "{}", out.0);
    assert_eq!(out.0["source"], "kubernetes");
    let row = audit::AuditRecord::for_call(
        &grant_with(json!({"allow": [{"ops": ["logs.read"],
            "target": {"type": "node", "node": "box4"}}]})),
        "homelab_logs",
        &notes,
    );
    assert_eq!(
        row.target,
        Some(
            json!({"type": "pod", "node": "box4", "namespace": "arm", "pod": "arm-5-x",
                    "container": "arm"})
        )
    );
}

/// The names a listing gives find the workload and the container again.
#[tokio::test]
async fn qualified_names_are_accepted() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, _h) = lab(tmp.path());
    let Json(out) = server
        .homelab_which(args(json!({"service": "arm/arm"})))
        .await;
    assert_eq!(out.0["kubernetes"][0]["name"], "arm", "{}", out.0);
    for service in ["arm/arm", "arm/arm-5-x", "arm/arm-5-x/arm"] {
        let Json(out) = server
            .homelab_logs(args(json!({"service": service, "node": "box4"})))
            .await;
        assert_eq!(out.0["service"], "arm/arm-5-x/arm", "{}", out.0);
    }
}

/// A rule on the whole node, and one on a project of the namespace's name,
/// both written for Docker: neither reaches k3s, and it is not asked.
#[tokio::test]
async fn no_grant_rule_reaches_k3s() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, h) = lab(tmp.path());
    for target in [
        json!({"type": "node", "node": "box4"}),
        json!({"type": "project", "node": "box4", "project": "arm"}),
    ] {
        let me = grant_with(json!({"allow": [{
            "ops": ["service.which", "service.status", "logs.read", "container.inspect"],
            "target": target}]}));
        let Json(out) = principal::scope(
            me.clone(),
            server.homelab_which(args(json!({"service": "arm"}))),
        )
        .await;
        assert!(out.0.get("kubernetes").is_none(), "{}", out.0);
        let Json(out) = principal::scope(me.clone(), server.homelab_status(args(json!({})))).await;
        assert!(!out.0.to_string().contains("arm-5-x"), "{}", out.0);
        for service in ["arm", "arm/arm-5-x"] {
            for engine in [json!(null), json!("kubernetes")] {
                let a = json!({"service": service, "engine": engine});
                let Json(out) =
                    principal::scope(me.clone(), server.homelab_logs(args(a.clone()))).await;
                assert!(out.0.get("error").is_some(), "{}", out.0);
                let Json(out) = principal::scope(me.clone(), server.homelab_inspect(args(a))).await;
                assert!(out.0.get("error").is_some(), "{}", out.0);
            }
        }
    }
    let me = grant_with(json!({"allow": [{"ops": ["node.stats"],
        "target": {"type": "node", "node": "box4"}}]}));
    let Json(out) =
        principal::scope(me, server.homelab_node_stats(args(json!({"node": "box4"})))).await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    assert!(out.0.get("kubernetes").is_none(), "{}", out.0);
    assert_eq!(kube_calls(&h), 0);
}

/// What changes a service resolves Docker only: a pod is no target.
#[tokio::test]
async fn a_change_never_resolves_to_a_pod() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, h) = lab(tmp.path());
    let Json(out) = server
        .homelab_docker_exec(args(json!({"service": "arm", "argv": ["id"]})))
        .await;
    assert_eq!(out.0["error"], "not_found", "{}", out.0);
    assert_eq!(kube_calls(&h), 0);
}

/// An OAuth client held to rules acts as the admin, and still sees no k3s.
#[tokio::test]
async fn a_restricted_client_does_not_reach_k3s() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, h) = lab(tmp.path());
    let me = Principal::Operator {
        credential: principal::OperatorCredential::OAuth,
        sub: Some("me".into()),
        client_id: Some("dbm".into()),
    };
    let spec: grants::GrantSpec = serde_json::from_value(json!({"allow": [{
        "ops": ["node.stats", "service.which", "service.status", "logs.read",
                "container.inspect"],
        "target": {"type": "node", "node": "box4"}}]}))
    .unwrap();
    principal::scope_client_limit(
        Some(principal::ClientLimit::Rules(Arc::new(spec))),
        principal::scope(me, async {
            let Json(out) = server
                .homelab_node_stats(args(json!({"node": "box4"})))
                .await;
            assert!(out.0.get("error").is_none(), "{}", out.0);
            let Json(out) = server.homelab_status(args(json!({}))).await;
            assert!(out.0.get("error").is_none(), "{}", out.0);
            let _ = server.homelab_which(args(json!({"service": "arm"}))).await;
            let Json(out) = server.homelab_logs(args(json!({"service": "arm"}))).await;
            assert!(out.0.get("error").is_some(), "{}", out.0);
            let Json(out) = server
                .homelab_inspect(args(json!({"service": "arm"})))
                .await;
            assert!(out.0.get("error").is_some(), "{}", out.0);
        }),
    )
    .await;
    assert_eq!(kube_calls(&h), 0);
}
