//! The k3s tools at the MCP edge: who is asked, who is refused, and what the
//! helper is told of the caller.

use std::sync::Mutex;

use hlctrl_core::priv_client::testing::FakeHelper;
use hlctrl_priv::baseline::item::Item;
use hlctrl_priv::proto::docker_ops::{
    ComposeBuild, ComposeConfig, ComposeLocate, ConfigReport, ContainerRow, CopyInResult, DockerPs,
    ExecResult, ExitResult, ImageInspect, ImageRef, ItemStatus, RenderItem,
};
use hlctrl_priv::proto::error::{ErrorKind, HelperError};
use hlctrl_priv::proto::kube_ops::{
    KubeList, KubeListResult, PodContainer, PodRow, WorkloadRef, WorkloadRow,
};
use hlctrl_priv::proto::kube_write::{
    KubeApplied, KubeApply, KubeCopyIn, KubeCreate, KubeCreated, KubeDiff, KubeExec, KubeImage,
    KubeImageLoad, KubeImageState, KubeImagesResult, KubeJob, KubeJobList, KubeJobListResult,
    KubeJobRemove, KubeJobStart, KubePlan, KubePull, KubeRemove, KubeRemoved, KubeRole, KubeScale,
    KubeScaled, KubeSources, ObjectRef, RenderedContainer,
};
use hlctrl_priv::proto::method::Method;
use hlctrl_priv::proto::stream::{Sha256Hex, StreamIn};

use hlctrl_priv::proto::fs_ops::{SecretInfo, SecretKeyLen, SecretKind, SecretPutResult};
use hlctrl_priv::proto::kube_write::{
    KubeSecretCopy, KubeSecretDelete, KubeSecretFrom, KubeSecretGenerate, KubeSecretList,
    KubeSecretListResult,
};
use hlctrl_priv::proto::types::Mutated;

use super::*;

fn digest() -> Sha256Hex {
    Sha256Hex::parse(&"a".repeat(64)).unwrap()
}

fn object(kind: &str, namespace: &str) -> ObjectRef {
    ObjectRef {
        kind: kind.into(),
        namespace: namespace.into(),
        name: "web".into(),
    }
}

pub(super) fn plan() -> KubePlan {
    KubePlan {
        digest: digest(),
        changes: vec![],
        unchanged: 1,
        items: vec![],
        unmanaged: vec![],
        orphans: vec![],
        claims: vec![],
        namespaces: vec!["media".into()],
        workloads: vec![object("Deployment", "media")],
        standards: None,
    }
}

fn host_path() -> RenderItem {
    RenderItem {
        service: Some("Deployment media/web".into()),
        item: Item::UnknownKey {
            path: "hostNetwork".into(),
            value: "true".into(),
        },
        elevated: true,
        rule: "kube:host_network".into(),
        status: ItemStatus::New,
    }
}

fn listing(privileged: bool) -> KubeListResult {
    let row = |namespace: &str| WorkloadRow {
        namespace: namespace.into(),
        kind: "Deployment".into(),
        name: "web".into(),
        uid: "u-1".into(),
        desired: 1,
        ready: 1,
        settled: true,
        privileged,
        host_paths: vec![],
    };
    let pod = |namespace: &str| PodRow {
        namespace: namespace.into(),
        name: "web-5-x".into(),
        uid: "u-2".into(),
        privileged,
        workload: Some(WorkloadRef {
            kind: "Deployment".into(),
            name: "web".into(),
        }),
        phase: "Running".into(),
        status: "Running".into(),
        ready: true,
        created_at: String::new(),
        host_paths: vec![],
        containers: vec![PodContainer {
            name: "web".into(),
            image: "web:latest".into(),
            init: false,
            state: "running".into(),
            reason: String::new(),
            ready: true,
            restarts: 0,
            image_id: "web@sha256:d0".into(),
        }],
    };
    KubeListResult {
        workloads: vec![row("media")],
        pods: vec![pod("media")],
        truncated: false,
    }
}

fn job() -> KubeJob {
    KubeJob {
        namespace: "media".into(),
        name: "web-job-1".into(),
        workload: "Deployment web".into(),
        state: "running".into(),
        started_at: String::new(),
        finished_at: String::new(),
    }
}

fn pulled() -> KubeImagesResult {
    KubeImagesResult {
        images: vec![KubeImageState {
            image: ImageRef::parse("web:latest").unwrap(),
            before: Some("sha256:c0".into()),
            id: "sha256:c1".into(),
            changed: true,
        }],
        left: vec![],
    }
}

/// Every role the helper was given, with the op.
type Roles = Arc<Mutex<Vec<(Method, KubeRole)>>>;

/// box4 with k3s, whose application `web` comes out as `plan`.
fn lab(
    tmp: &std::path::Path,
    plan: KubePlan,
    privileged: bool,
) -> (HomelabServer, FakeHelper, Roles) {
    std::fs::create_dir_all(tmp.join("inventory")).unwrap();
    std::fs::write(
        tmp.join("inventory/nodes.yaml"),
        "nodes:\n  box4:\n    ssh_host: box4\n    ssh_user: admin\n    kubernetes: true\n",
    )
    .unwrap();
    let h = FakeHelper::new();
    h.on::<DockerPs, _>(|_| Ok(vec![]));
    h.on::<ComposeLocate, _>(|_| Err(HelperError::new(ErrorKind::NotFound, "none")));
    let roles = cluster(&h, plan, privileged);
    (test_server(tmp, Arc::new(h.clone())), h, roles)
}

/// Have `h` answer every `kube.*` op the tools send.
pub(super) fn cluster(h: &FakeHelper, plan: KubePlan, privileged: bool) -> Roles {
    let roles: Roles = Arc::default();
    macro_rules! on {
        ($op:ident, |$p:ident| $out:expr) => {{
            let roles = Arc::clone(&roles);
            h.on::<$op, _>(move |$p| {
                roles.lock().unwrap().push((Method::$op, $p.role.clone()));
                Ok($out)
            });
        }};
    }
    on!(KubeList, |p| listing(privileged));
    let diffed = plan.clone();
    on!(KubeDiff, |p| diffed.clone());
    on!(KubeApply, |p| {
        assert_eq!(p.expected_digest, Some(digest()));
        KubeApplied {
            plan: plan.clone(),
            pruned: vec![],
        }
    });
    on!(KubeRemove, |p| KubeRemoved {
        digest: digest(),
        namespaces: vec!["media".into()],
        objects: vec![object("Deployment", "media")],
        claims: vec![],
        kept: vec![],
        unmanaged: vec![],
    });
    on!(KubeScale, |p| KubeScaled {
        changed: true,
        replicas: Some(0),
    });
    on!(KubeJobStart, |p| job());
    on!(KubeJobList, |p| KubeJobListResult { jobs: vec![job()] });
    on!(KubeJobRemove, |p| job());
    {
        let roles = Arc::clone(&roles);
        h.on_ctx::<KubeExec, _>(move |ctx, p| {
            roles.lock().unwrap().push((Method::KubeExec, p.role));
            ctx.write_output(1, b"uid=0\n")?;
            Ok(ExecResult {
                exit_code: 0,
                timed_out: false,
                truncated: false,
                redactions: 0,
                scrub_incomplete: false,
            })
        });
    }
    on!(KubePull, |p| pulled());
    on!(KubeCreate, |p| {
        assert!(p.manifests.contains("image: blog\n"), "{}", p.manifests);
        KubeCreated {
            dir: format!("/srv/k3s/{}", p.app.as_str()),
            kustomization: format!("namespace: {}\n", p.namespace.as_str()),
        }
    });
    on!(KubeImageLoad, |p| {
        assert_eq!(p.project.as_str(), "web");
        pulled()
    });
    h.on::<KubeImage, _>(|p| {
        assert_eq!(p.image.as_str(), "web:latest");
        Ok(ImageInspect {
            id: "sha256:c1".into(),
            repo_digests: vec!["web@sha256:d1".into()],
            os: "linux".into(),
            arch: "amd64".into(),
            variant: None,
            healthcheck: None,
        })
    });
    {
        let roles = Arc::clone(&roles);
        h.on_ctx::<KubeCopyIn, _>(move |ctx, p| {
            roles.lock().unwrap().push((Method::KubeCopyIn, p.role));
            ctx.read_input(&StreamIn::for_bytes(b"hello"))?;
            Ok(CopyInResult {
                path: p.file.path,
                size: p.file.size.get(),
                sha256: p.file.sha256,
                verified: true,
                replaced: false,
            })
        });
    }
    roles
}

fn args<T: serde::de::DeserializeOwned>(v: Value) -> Parameters<T> {
    Parameters(serde_json::from_value(v).expect("tool arguments"))
}

fn owner() -> Principal {
    Principal::Operator {
        credential: principal::OperatorCredential::OAuth,
        sub: Some("me".into()),
        client_id: Some("cc".into()),
    }
}

const WRITES: &[&str] = &[
    "kube.diff",
    "kube.apply",
    "kube.scale",
    "kube.remove",
    "kube.exec",
    "kube.copy_in",
    "kube.pull",
    "kube.create",
    "kube.build",
    "kube.job",
    "kube.job_read",
    "kube.job_remove",
];

fn of_namespace(namespace: &str) -> Principal {
    grant_with(json!({"allow": [{"ops": WRITES,
        "target": {"type": "namespace", "node": "box4", "namespace": namespace}}]}))
}

fn sent(roles: &Roles, m: Method) -> Vec<KubeRole> {
    let roles = roles.lock().unwrap();
    roles
        .iter()
        .filter(|(x, _)| *x == m)
        .map(|(_, r)| r.clone())
        .collect()
}

fn asked(v: &Value) -> bool {
    v["error"]
        .as_str()
        .is_some_and(|e| e.starts_with("approval"))
}

fn apply() -> Value {
    json!({"app": "web", "wait_seconds": 0, "reason": "update"})
}

/// An apply that adds nothing risky runs; one that newly reaches the host, or
/// prunes, is asked about and nothing is applied.
#[tokio::test]
async fn the_owner_is_asked_about_what_an_apply_adds() {
    let reaching = KubePlan {
        items: vec![host_path()],
        ..plan()
    };
    let pruning = KubePlan {
        orphans: vec![object("Service", "media")],
        ..plan()
    };
    for (plan, prune, asks) in [
        (plan(), false, false),
        (reaching, false, true),
        (pruning.clone(), false, false),
        (pruning, true, true),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let (server, h, roles) = lab(tmp.path(), plan, false);
        let mut a = apply();
        a["prune"] = json!(prune);
        let Json(out) = principal::scope(owner(), server.homelab_k3s_apply(args(a))).await;
        assert_eq!(asked(&out.0), asks, "{}", out.0);
        assert_eq!(h.calls_of(Method::KubeApply).len(), usize::from(!asks));
        if !asks {
            assert_eq!(out.0["settled"], true, "{}", out.0);
            assert_eq!(sent(&roles, Method::KubeApply), [KubeRole::Admin]);
        }
    }
}

/// A grant applies what is all in its namespaces, as a tenant of them, and is
/// asked nothing.
#[tokio::test]
async fn a_grant_applies_within_its_namespaces_alone() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, h, roles) = lab(tmp.path(), plan(), false);
    let Json(out) = principal::scope(
        of_namespace("media"),
        server.homelab_k3s_apply(args(apply())),
    )
    .await;
    assert!(out.0.get("error").is_none(), "{}", out.0);
    for r in sent(&roles, Method::KubeApply) {
        let KubeRole::Tenant(t) = r else {
            panic!("the helper was told admin")
        };
        let names: Vec<&str> = t.namespaces.iter().map(|n| n.as_str()).collect();
        assert_eq!(names, ["media"]);
    }
    assert_eq!(h.calls_of(Method::KubeApply).len(), 1);

    // An object in a second namespace, and an application with none at all.
    for namespaces in [vec!["media".to_string(), "other".into()], vec![]] {
        let tmp = tempfile::tempdir().unwrap();
        let wide = KubePlan {
            namespaces,
            ..plan()
        };
        let (server, h, _) = lab(tmp.path(), wide, false);
        let Json(out) = principal::scope(
            of_namespace("media"),
            server.homelab_k3s_apply(args(apply())),
        )
        .await;
        assert_eq!(out.0["error"], "forbidden_by_grant", "{}", out.0);
        assert!(h.calls_of(Method::KubeApply).is_empty());
    }
}

/// Rules written for Docker, and a namespace taken away by a deny, reach no
/// k3s tool; the node is not asked.
#[tokio::test]
async fn other_rules_and_denied_namespaces_reach_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, h, _) = lab(tmp.path(), plan(), false);
    let ns = json!({"type": "namespace", "node": "box4", "namespace": "media"});
    for me in [
        grant_with(json!({"allow": [{"ops": ["compose.up"],
            "target": {"type": "project", "node": "box4", "project": "media"}}]})),
        grant_with(json!({"allow": [{"ops": WRITES, "target": ns}],
            "deny": [{"ops": WRITES, "target": ns}]})),
        grant_with(json!({"allow": [{"ops": WRITES, "target": ns}],
            "deny": [{"ops": WRITES, "target": {"type": "node", "node": "box4"}}]})),
    ] {
        let Json(out) = principal::scope(me.clone(), server.homelab_k3s_apply(args(apply()))).await;
        assert_eq!(out.0["error"], "forbidden_by_grant", "{}", out.0);
        let a = json!({"pod": "media/web", "argv": ["id"], "reason": "look"});
        let Json(out) = principal::scope(me.clone(), server.homelab_k3s_exec(args(a))).await;
        assert_eq!(out.0["error"], "forbidden_by_grant", "{}", out.0);
        let Json(out) = principal::scope(me, server.homelab_k3s_job_status(args(json!({})))).await;
        assert_eq!(out.0["error"], "forbidden_by_grant", "{}", out.0);
    }
    assert!(h.methods().is_empty(), "{:?}", h.methods());
}

/// A new application is written in a namespace of the caller's, and nothing
/// is applied.
#[tokio::test]
async fn an_application_is_made() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, h, roles) = lab(tmp.path(), plan(), false);
    let make = |ns: &str| json!({"app": "blog", "namespace": ns, "image": "blog", "reason": "new"});
    for who in [owner(), of_namespace("media")] {
        let tool = server.homelab_k3s_create(args(make("media")));
        let Json(out) = principal::scope(who, tool).await;
        assert_eq!(out.0["dir"], "/srv/k3s/blog", "{}", out.0);
        assert_eq!(out.0["files"]["kustomization.yaml"], "namespace: media\n");
        assert_eq!(out.0["next"][1]["tool"], "homelab_k3s_apply");
    }
    assert!(matches!(
        sent(&roles, Method::KubeCreate)[..],
        [KubeRole::Admin, KubeRole::Tenant(_)]
    ));
    let tool = server.homelab_k3s_create(args(make("other")));
    let Json(out) = principal::scope(of_namespace("media"), tool).await;
    assert_eq!(out.0["error"], "forbidden_by_grant", "{}", out.0);
    assert_eq!(h.calls_of(Method::KubeCreate).len(), 2);
    assert!(h.calls_of(Method::KubeApply).is_empty());
}

/// The manifest standards: shown by a diff, told the owner with the apply,
/// and refused a tenant before anything is applied.
#[tokio::test]
async fn manifests_keep_the_standards() {
    let tmp = tempfile::tempdir().unwrap();
    let pinned = KubePlan {
        standards: Some(KubeSources {
            containers: vec![RenderedContainer {
                workload: object("Deployment", "media"),
                name: "web".into(),
                image: "web:1".into(),
                init: false,
                probed: true,
                privileged: false,
                no_new_privileges: true,
                cap_add: vec![],
            }],
            lines: vec![],
        }),
        ..plan()
    };
    let (mut server, h, _) = lab(tmp.path(), pinned, false);
    let diff = || args(json!({"app": "web"}));
    let Json(out) = principal::scope(owner(), server.homelab_k3s_diff(diff())).await;
    assert!(out.0.get("standards").is_none(), "off: {}", out.0);

    server.policy = crate::policy::SharedPolicy::new(
        crate::policy::PolicyConfig::from_yaml(
            "standards: {enabled: true, traefik_project: traefik}",
        )
        .unwrap(),
    );
    for who in [owner(), of_namespace("media")] {
        let Json(out) = principal::scope(who, server.homelab_k3s_diff(diff())).await;
        let found = &out.0["standards"]["findings"][0]["rule"];
        assert_eq!(found, "standards:image_pin", "{}", out.0);
        assert!(out.0["standards"].get("containers").is_none());
    }
    let tenant = of_namespace("media");
    let Json(out) = principal::scope(tenant, server.homelab_k3s_apply(args(apply()))).await;
    assert_eq!(out.0["error"], "denied", "{}", out.0);
    assert_eq!(out.0["data"]["rule"], "standards", "{}", out.0);
    assert!(h.calls_of(Method::KubeApply).is_empty());
    let Json(out) = principal::scope(owner(), server.homelab_k3s_apply(args(apply()))).await;
    let found = &out.0["standards"]["findings"];
    assert_eq!(found.as_array().map(Vec::len), Some(1), "{}", out.0);
    assert_eq!(h.calls_of(Method::KubeApply).len(), 1);
}

/// A workload's images are checked, pulled, and built as a compose project
/// says. A grant needs that project for the build as well.
#[tokio::test]
async fn images_of_a_workload() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, h, roles) = lab(tmp.path(), plan(), false);
    h.on::<DockerPs, _>(|_| {
        Ok(vec![ContainerRow {
            state: "exited".into(),
            ..compose_row("web", "web")
        }])
    });
    let adds: Arc<Mutex<Vec<RenderItem>>> = Arc::default();
    let items = Arc::clone(&adds);
    h.on::<ComposeConfig, _>(move |_| {
        Ok(ConfigReport {
            ok: true,
            items: items.lock().unwrap().clone(),
            ..ConfigReport::default()
        })
    });
    let exit = Arc::new(Mutex::new(0));
    let code = Arc::clone(&exit);
    h.on_ctx::<ComposeBuild, _>(move |ctx, p| {
        assert!(p.no_cache);
        ctx.write_output(1, b"step 1\n")?;
        Ok(ExitResult {
            exit_code: *code.lock().unwrap(),
            redactions: 0,
        })
    });
    macro_rules! call {
        ($who:expr, $tool:ident, $a:expr) => {{
            let Json(out) = principal::scope($who, server.$tool(args($a))).await;
            out.0
        }};
    }
    let check = json!({"service": "media/web"});
    let reads = |ns: &str| {
        grant_with(json!({"allow": [{"ops": ["compose.check"],
            "target": {"type": "namespace", "node": "box4", "namespace": ns}}]}))
    };
    for who in [owner(), reads("media")] {
        let out = call!(who, homelab_check, check.clone());
        assert_eq!(out["checks"][0]["is_stale"], true, "{out}");
        assert_eq!(out["checks"][0]["container_digest"], "sha256:d0", "{out}");
        assert_eq!(
            out["checks"][0]["registry"]["state"], "not_checked",
            "{out}"
        );
    }
    let out = call!(reads("other"), homelab_check, check);
    assert_eq!(out["error"], "forbidden_by_grant", "{out}");

    let pull = json!({"workload": "media/web", "reason": "new"});
    let out = call!(of_namespace("media"), homelab_k3s_pull, pull);
    assert_eq!(out["images"][0]["changed"], true, "{out}");
    assert_eq!(out["next"][0]["args"]["action"], "restart", "{out}");
    assert!(matches!(
        sent(&roles, Method::KubePull).pop(),
        Some(KubeRole::Tenant(_))
    ));

    let build = json!({"workload": "media/web", "service": "web", "no_cache": true,
                       "reason": "new"});
    let out = call!(of_namespace("media"), homelab_k3s_build, build.clone());
    assert_eq!(out["error"], "forbidden_by_grant", "{out}");
    assert!(h.calls_of(Method::ComposeBuild).is_empty());
    let both = grant_with(json!({"allow": [
        {"ops": ["kube.build"], "exec_privileged": true,
         "target": {"type": "namespace", "node": "box4", "namespace": "media"}},
        {"ops": ["compose.rebuild"],
         "target": {"type": "project", "node": "box4", "project": "web"}}]}));
    for who in [owner(), both] {
        let out = call!(who, homelab_k3s_build, build.clone());
        assert_eq!(out["ok"], true, "{out}");
        assert_eq!(out["build"]["stdout"], "step 1", "{out}");
        assert_eq!(out["images"][0]["id"], "sha256:c1", "{out}");
    }
    let Some(KubeRole::Tenant(t)) = sent(&roles, Method::KubeImageLoad).pop() else {
        panic!("a grant loads as a tenant");
    };
    assert!(t.exec_privileged);
    assert!(h.calls_of(Method::ComposeRun).is_empty());
    let loads = h.calls_of(Method::KubeImageLoad).len();
    // What the compose project newly reaches is asked about, as a rebuild does.
    *adds.lock().unwrap() = vec![RenderItem {
        service: Some("web".into()),
        item: Item::Privileged,
        elevated: true,
        rule: "capability:privileged".into(),
        status: ItemStatus::New,
    }];
    let builds = h.calls_of(Method::ComposeBuild).len();
    let out = call!(owner(), homelab_k3s_build, build.clone());
    assert!(asked(&out), "{out}");
    assert_eq!(h.calls_of(Method::ComposeBuild).len(), builds);
    adds.lock().unwrap().clear();

    *exit.lock().unwrap() = 1;
    let out = call!(owner(), homelab_k3s_build, build);
    assert_eq!(out["error"], "build_failed", "{out}");
    assert_eq!(h.calls_of(Method::KubeImageLoad).len(), loads);
}

/// A file in a pod is asked about and allowed as a command is.
#[tokio::test]
async fn copy_in_as_exec() {
    let a = || {
        json!({"pod": "media/web", "path": "/etc/app.conf", "content": "hello",
               "mode": "0600", "reason": "try"})
    };
    for asks in [false, true] {
        let tmp = tempfile::tempdir().unwrap();
        let (server, h, roles) = lab(tmp.path(), plan(), asks);
        let Json(out) = principal::scope(owner(), server.homelab_k3s_copy_in(args(a()))).await;
        assert_eq!(asked(&out.0), asks, "{}", out.0);
        if asks {
            assert!(h.calls_of(Method::KubeCopyIn).is_empty());
            continue;
        }
        assert_eq!(out.0["verified"], true, "{}", out.0);
        assert_eq!(out.0["size"], 5, "{}", out.0);
        let file = h.calls_of(Method::KubeCopyIn)[0].params["file"].clone();
        assert_eq!(file["mode"], 0o600, "{file}");
        assert!(file.get("uid").is_none(), "{file}");
        let rule = json!({"ops": ["kube.copy_in"],
                          "target": {"type": "namespace", "node": "box4", "namespace": "media"}});
        let me = grant_with(json!({"allow": [rule]}));
        let Json(out) = principal::scope(me, server.homelab_k3s_copy_in(args(a()))).await;
        assert_eq!(out.0["verified"], true, "{}", out.0);
        assert!(matches!(
            sent(&roles, Method::KubeCopyIn).pop(),
            Some(KubeRole::Tenant(_))
        ));
        let mut both = a();
        both["content_base64"] = json!("aGVsbG8=");
        let Json(out) = principal::scope(owner(), server.homelab_k3s_copy_in(args(both))).await;
        assert_eq!(out.0["error"], "invalid_input", "{}", out.0);
    }
}

/// A command in a pod that reaches the host is asked about, and is a
/// tenant's only with the allowance of a rule for that namespace.
#[tokio::test]
async fn exec_in_a_privileged_pod() {
    let a = || json!({"pod": "media/web", "argv": ["id"], "reason": "look"});
    for (privileged, asks) in [(false, false), (true, true)] {
        let tmp = tempfile::tempdir().unwrap();
        let (server, h, _) = lab(tmp.path(), plan(), privileged);
        let Json(out) = principal::scope(owner(), server.homelab_k3s_exec(args(a()))).await;
        assert_eq!(asked(&out.0), asks, "{}", out.0);
        assert_eq!(h.calls_of(Method::KubeExec).len(), usize::from(!asks));
        if !asks {
            assert_eq!(out.0["stdout"], "uid=0\n", "{}", out.0);
        }
    }
    for (elsewhere, allowed) in [("other", false), ("media", true)] {
        let tmp = tempfile::tempdir().unwrap();
        let (server, _h, roles) = lab(tmp.path(), plan(), true);
        let rule = |ns: &str, privileged: bool| {
            json!({"ops": ["kube.exec"], "exec_privileged": privileged,
                   "target": {"type": "namespace", "node": "box4", "namespace": ns}})
        };
        let me = grant_with(json!({"allow": [rule("media", false), rule(elsewhere, true)]}));
        let _ = principal::scope(me, server.homelab_k3s_exec(args(a()))).await;
        let role = sent(&roles, Method::KubeExec).remove(0);
        let KubeRole::Tenant(t) = role else {
            panic!("the helper was told admin")
        };
        assert_eq!(t.exec_privileged, allowed, "{elsewhere}");
        assert_eq!(t.namespaces.len(), 1);
    }
}

/// Removals ask the owner every time; a preflight does not, and deletes
/// nothing.
#[tokio::test]
async fn a_removal_is_asked_about() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, h, _) = lab(tmp.path(), plan(), false);
    let a = json!({"app": "web", "reason": "gone"});
    let Json(out) = principal::scope(owner(), server.homelab_k3s_remove(args(a))).await;
    assert!(asked(&out.0), "{}", out.0);
    let a = json!({"app": "web", "preflight": true});
    let Json(out) = principal::scope(owner(), server.homelab_k3s_remove(args(a))).await;
    assert_eq!(out.0["objects"][0]["kind"], "Deployment", "{}", out.0);
    for c in h.calls_of(Method::KubeRemove) {
        assert_eq!(c.params["dry_run"], true);
    }
    let a = json!({"job": "media/web-job-1", "reason": "done"});
    let Json(out) = principal::scope(owner(), server.homelab_k3s_job_remove(args(a))).await;
    assert!(asked(&out.0), "{}", out.0);
    assert!(h.calls_of(Method::KubeJobRemove).is_empty());
}

#[tokio::test]
async fn scale_and_jobs() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, h, _) = lab(tmp.path(), plan(), false);
    let scale = |v: Value| server.homelab_k3s_scale(args(v));
    for bad in [
        json!({"workload": "media/web", "action": "scale"}),
        json!({"workload": "media/web", "action": "stop", "replicas": 2}),
        json!({"workload": "web", "action": "stop"}),
    ] {
        let Json(out) = principal::scope(owner(), scale(bad)).await;
        assert_eq!(out.0["error"], "invalid_input", "{}", out.0);
    }
    assert!(h.calls_of(Method::KubeScale).is_empty());
    let a = json!({"workload": "media/web", "action": "stop", "wait_seconds": 0});
    let Json(out) = principal::scope(owner(), scale(a)).await;
    assert_eq!(out.0["action"], "stop", "{}", out.0);
    assert_eq!(h.calls_of(Method::KubeScale)[0].params["uid"], "u-1");

    let a = json!({"workload": "media/web", "argv": ["sh", "-c", "true"], "reason": "once"});
    let Json(out) =
        principal::scope(of_namespace("media"), server.homelab_k3s_job_start(args(a))).await;
    assert_eq!(out.0["name"], "media/web-job-1", "{}", out.0);
    let Json(out) = principal::scope(
        of_namespace("media"),
        server.homelab_k3s_job_status(args(json!({}))),
    )
    .await;
    assert_eq!(out.0["jobs"][0]["state"], "running", "{}", out.0);
    let a = json!({"job": "media/web-job-1", "reason": "done"});
    let Json(out) = principal::scope(
        of_namespace("media"),
        server.homelab_k3s_job_remove(args(a)),
    )
    .await;
    assert_eq!(out.0["removed"]["name"], "web-job-1", "{}", out.0);
}

/// A namespace rule serves the reads too, by the plain name, and the helper
/// is asked as its tenant.
#[tokio::test]
async fn a_namespace_rule_reads_its_pods() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, _h, roles) = lab(tmp.path(), plan(), false);
    let me = grant_with(json!({"allow": [{"ops": ["service.which", "service.status",
        "container.inspect"],
        "target": {"type": "namespace", "node": "box4", "namespace": "media"}}]}));
    let Json(out) = principal::scope(
        me.clone(),
        server.homelab_which(args(json!({"service": "web"}))),
    )
    .await;
    assert_eq!(out.0["kubernetes"][0]["namespace"], "media", "{}", out.0);
    let Json(out) = principal::scope(me, server.homelab_status(args(json!({})))).await;
    assert_eq!(
        out.0["nodes"][0]["kubernetes"][0]["name"], "web",
        "{}",
        out.0
    );
    for r in sent(&roles, Method::KubeList) {
        assert!(matches!(r, KubeRole::Tenant(_)));
    }
}

/// Compose does not start what k3s runs already: the owner is asked, a grant
/// is refused, and either way no compose command ran.
#[tokio::test]
async fn compose_up_beside_k3s() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, h, _) = lab(tmp.path(), plan(), false);
    h.on::<DockerPs, _>(|_| {
        Ok(vec![ContainerRow {
            state: "exited".into(),
            ..compose_row("web", "web")
        }])
    });
    let verb = |op: &str| json!({"service": "web", "operation": op, "reason": "go"});
    let up = || verb("start");
    // A restart starts a stopped container too.
    let Json(out) = principal::scope(owner(), server.homelab_compose(args(verb("restart")))).await;
    assert!(asked(&out.0), "{}", out.0);
    let Json(out) = principal::scope(owner(), server.homelab_compose(args(up()))).await;
    assert!(asked(&out.0), "{}", out.0);
    let me = grant_with(json!({"allow": [{"ops": ["compose.start"],
        "target": {"type": "project", "node": "box4", "project": "web"}}]}));
    let Json(out) = principal::scope(me, server.homelab_compose(args(up()))).await;
    assert_eq!(out.0["data"]["rule"], "runs_on_k3s", "{}", out.0);
    assert!(h.calls_of(Method::ComposeRun).is_empty());
}

/// k3s does not start what compose runs already: the owner is asked, a grant
/// is refused. Docker that cannot be asked is said, and stops nothing.
#[tokio::test]
async fn k3s_beside_compose() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, h, _) = lab(tmp.path(), plan(), false);
    h.on::<DockerPs, _>(|_| Ok(vec![compose_row("web", "web")]));
    macro_rules! call {
        ($who:expr, $tool:ident, $a:expr) => {{
            let Json(out) = principal::scope($who, server.$tool(args($a))).await;
            out.0
        }};
    }
    let start = json!({"workload": "media/web", "action": "start", "wait_seconds": 0});
    let job = json!({"workload": "media/web", "argv": ["id"]});
    for grant in [false, true] {
        let who = || {
            if grant {
                of_namespace("media")
            } else {
                owner()
            }
        };
        for out in [
            call!(who(), homelab_k3s_apply, apply()),
            call!(who(), homelab_k3s_scale, start.clone()),
            call!(who(), homelab_k3s_job_start, job.clone()),
        ] {
            if grant {
                assert_eq!(out["data"]["rule"], "runs_in_compose", "{out}");
            } else {
                assert!(asked(&out), "{out}");
            }
        }
    }
    for m in [Method::KubeApply, Method::KubeScale, Method::KubeJobStart] {
        assert!(h.calls_of(m).is_empty());
    }
    let stop = json!({"workload": "media/web", "action": "stop", "wait_seconds": 0});
    let out = call!(owner(), homelab_k3s_scale, stop);
    assert_eq!(out["action"], "stop", "{out}");
    h.on::<DockerPs, _>(|_| Err(HelperError::new(ErrorKind::Internal, "docker broke")));
    let out = call!(owner(), homelab_k3s_apply, apply());
    assert!(
        out["compose_note"]
            .as_str()
            .unwrap()
            .contains("docker broke"),
        "{out}"
    );
    h.on::<DockerPs, _>(|_| {
        Err(HelperError::new(ErrorKind::Unavailable, "no docker").with("feature", "docker"))
    });
    let out = call!(owner(), homelab_k3s_apply, apply());
    assert!(
        out["compose_note"].is_null() && out["changelog"].is_object(),
        "{out}"
    );
}

/// Claims that go with a StatefulSet's pods are the owner's to lose.
#[tokio::test]
async fn a_stop_that_deletes_claims_is_asked_about() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, h, _) = lab(tmp.path(), plan(), false);
    h.on::<KubeScale, _>(|p| {
        assert!(!p.delete_claims);
        Err(HelperError::new(ErrorKind::Conflict, "claims go")
            .with("reason", "deletes_claims")
            .with("claims", json!([object("PersistentVolumeClaim", "media")])))
    });
    let a = json!({"workload": "media/web", "action": "stop", "wait_seconds": 0});
    let Json(out) = principal::scope(owner(), server.homelab_k3s_scale(args(a))).await;
    assert!(asked(&out.0), "{}", out.0);
    let mut p = plan();
    p.claims = vec![object("PersistentVolumeClaim", "media")];
    cluster(&h, p, false);
    let Json(out) = principal::scope(owner(), server.homelab_k3s_apply(args(apply()))).await;
    assert!(asked(&out.0), "{}", out.0);
    assert!(h.calls_of(Method::KubeApply).is_empty());
}

/// A grant that covers a project and a namespace reads its containers while
/// k3s is down, and is told that k3s was not asked.
#[tokio::test]
async fn docker_reads_do_not_need_k3s() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, h, _) = lab(tmp.path(), plan(), false);
    h.on::<DockerPs, _>(|_| Ok(vec![compose_row("db", "db")]));
    h.on::<KubeList, _>(|_| Err(HelperError::new(ErrorKind::Unavailable, "k3s is down")));
    let rule = |target: Value| json!({"ops": ["container.inspect"], "target": target});
    let me = grant_with(json!({"allow": [
        rule(json!({"type": "project", "node": "box4", "project": "db"})),
        rule(json!({"type": "namespace", "node": "box4", "namespace": "media"}))]}));
    let a = json!({"service": "db"});
    let Json(out) = principal::scope(me, server.homelab_inspect(args(a))).await;
    // This node has no such op: the read got as far as Docker.
    assert_eq!(out.0["op"], "docker.container_detail", "{}", out.0);
}

/// A node whose ZFS dataset `tank/k3s` holds the manifests, and
/// the secrets of the application `web`, whose kustomization names `media`.
fn with_secrets(h: &FakeHelper) {
    use hlctrl_priv::proto::zfs_ops::{
        ZfsResolvePath, ZfsResolvePathResult, ZfsSnapshot, ZfsSnapshotResult,
    };
    let mut policy = hlctrl_core::priv_client::testing::policy(
        &[("k3s", "/srv/k3s", false)],
        Default::default(),
    );
    policy.fs.allow_datasets = vec!["tank/*".into()];
    h.with_policy(policy);
    h.on::<ZfsResolvePath, _>(|_| {
        Ok(ZfsResolvePathResult {
            dataset: Some(serde_json::from_value(json!("tank/k3s")).unwrap()),
            snapshot: None,
            mountpoint: None,
        })
    });
    h.on::<ZfsSnapshot, _>(|p| {
        let name = format!("{}@pre-{}-20260101T000000", p.dataset, p.slug);
        Ok(ZfsSnapshotResult {
            snapshot: serde_json::from_value(json!(name)).unwrap(),
        })
    });
    h.on::<KubeSecretList, _>(|p| {
        let namespace = "media".to_string();
        if let KubeRole::Tenant(t) = &p.role
            && !t.namespaces.iter().any(|n| n.as_str() == namespace)
        {
            return Err(
                HelperError::new(ErrorKind::Denied, "not yours").with("rule", "tenant_scope")
            );
        }
        Ok(KubeSecretListResult {
            dir: format!("/srv/k3s/{}", p.app.as_str()),
            namespace: Some(namespace),
            entries: vec![SecretInfo {
                name: "web.env".into(),
                kind: SecretKind::Env,
                size: 8,
                mtime_ns: 0,
                uid: 0,
                gid: 0,
                owner: None,
                group: None,
                mode: 0o600,
                value_len: None,
                keys: Some(vec![SecretKeyLen {
                    key: "PW".into(),
                    value_len: Some(4),
                }]),
                keys_error: None,
            }],
        })
    });
    let put = || SecretPutResult {
        created: false,
        replaced: true,
        before: None,
        after: None,
    };
    h.on::<KubeSecretGenerate, _>(move |_| Ok(put()));
    h.on::<KubeSecretCopy, _>(move |_| Ok(put()));
    h.on::<KubeSecretDelete, _>(|_| {
        Ok(Mutated {
            before: None,
            after: None,
        })
    });
}

fn secrets_grant(namespace: &str) -> Principal {
    let ops = [
        "secret.list",
        "secret.generate",
        "secret.copy",
        "secret.delete",
        "secret.delete_preflight",
    ];
    grant_with(json!({"allow": [{"ops": ops,
        "target": {"type": "namespace", "node": "box4", "namespace": namespace}}]}))
}

/// The secret tools on a k3s application: a grant by its namespace alone, the
/// admin anywhere and asked about a delete.
#[tokio::test]
async fn secrets_of_an_application() {
    let tmp = tempfile::tempdir().unwrap();
    let (server, h, _) = lab(tmp.path(), plan(), false);
    with_secrets(&h);
    let nodes = tmp.path().join("inventory/nodes.yaml");
    let yaml = std::fs::read_to_string(&nodes).unwrap() + "    filesystem: zfs\n";
    std::fs::write(&nodes, yaml).unwrap();
    h.on::<DockerPs, _>(|_| Ok(vec![compose_row("old", "old")]));
    macro_rules! call {
        ($who:expr, $tool:ident, $a:expr) => {{
            let Json(out) = principal::scope($who, server.$tool(args($a))).await;
            out.0
        }};
    }
    let key = |extra: Value| {
        let mut v = json!({"app": "web", "name": "web.env", "key": "PW", "reason": "rotate"});
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        v
    };
    let copy = |from: Value| {
        let mut v = json!({"to_app": "web", "to_name": "web.env", "to_key": "PW",
                           "from_name": "old.env", "from_key": "PW", "reason": "move"});
        for (k, x) in from.as_object().unwrap() {
            v[k] = x.clone();
        }
        v
    };
    for who in [owner, || secrets_grant("media")] {
        let out = call!(who(), homelab_secret_list, json!({"app": "web"}));
        assert_eq!(out["secrets"][0]["keys"], json!(["PW"]), "{out}");
        let out = call!(
            who(),
            homelab_secret_generate,
            key(json!({"replace": true}))
        );
        assert_eq!(out["path"], "/srv/k3s/web/secrets/web.env", "{out}");
        assert_eq!(out["next"][0]["tool"], "homelab_k3s_apply");
        assert_eq!(out["snapshot"], json!(["tank/k3s@pre-web-20260101T000000"]));
        assert!(out["changelog"].is_object(), "{out}");
        let out = call!(
            who(),
            homelab_secret_copy,
            copy(json!({"from_app": "other"}))
        );
        assert_eq!(out["from"]["app"], "other", "{out}");
        let out = call!(
            who(),
            homelab_secret_delete,
            key(json!({"preflight": true}))
        );
        assert_eq!(out["would"], "remove", "{out}");
    }
    let all =
        h.calls_of(Method::KubeSecretGenerate).len() + h.calls_of(Method::KubeSecretCopy).len();
    assert_eq!(all, 4);

    // A delete asks the owner, and is the grant's to make.
    let out = call!(owner(), homelab_secret_delete, key(json!({})));
    assert!(asked(&out), "{out}");
    assert!(h.calls_of(Method::KubeSecretDelete).is_empty());
    let out = call!(
        secrets_grant("media"),
        homelab_secret_delete,
        key(json!({}))
    );
    assert!(out["error"].is_null(), "{out}");

    // Out of a compose project: the owner's alone.
    let out = call!(
        owner(),
        homelab_secret_copy,
        copy(json!({"from_service": "old"}))
    );
    assert_eq!(out["from"]["service"], "old", "{out}");
    let sent = h.calls_of(Method::KubeSecretCopy);
    let last: KubeSecretFrom = serde_json::from_value(sent[2].params["from"].clone()).unwrap();
    assert!(matches!(last, KubeSecretFrom::Project(_)), "{last:?}");
    let out = call!(
        secrets_grant("media"),
        homelab_secret_copy,
        copy(json!({"from_service": "old"}))
    );
    assert_eq!(out["error"], "forbidden_by_grant", "{out}");

    // Another namespace, and a rule for a compose project of the same name.
    let project = grant_with(json!({"allow": [{"ops": ["secret.list", "secret.generate"],
        "target": {"type": "project", "node": "box4", "project": "web"}}]}));
    for who in [secrets_grant("other"), project] {
        for out in [
            call!(who.clone(), homelab_secret_list, json!({"app": "web"})),
            call!(who.clone(), homelab_secret_generate, key(json!({}))),
        ] {
            assert!(!out["error"].is_null(), "{out}");
        }
    }
    assert_eq!(h.calls_of(Method::KubeSecretGenerate).len(), 2);

    // One place, and only one.
    for a in [json!({}), json!({"app": "web", "service": "web"})] {
        let out = call!(owner(), homelab_secret_list, a);
        assert_eq!(out["error"], "invalid_input", "{out}");
    }
    let back = json!({"from_app": "web", "from_name": "a", "to_service": "old", "to_name": "a"});
    let out = call!(owner(), homelab_secret_copy, back);
    assert_eq!(out["error"], "invalid_input", "{out}");
}
