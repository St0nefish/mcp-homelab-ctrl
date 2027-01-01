//! The proposal tools at the MCP edge: `homelab_propose` captures each step
//! through the real service without running it, the propose-only refusal of
//! a direct call, dedupe and the rate cap, and who reads which proposal.

use hlctrl_core::priv_client::proto::docker_ops::{ContainerRow, DockerPs, PsFilter};
use hlctrl_core::priv_client::testing::FakeHelper;
use hlctrl_priv::proto::docker_ops::{
    ComposeJobStart, ComposeOneshot, DockerContainerRemove, DockerCopyIn, DockerExec,
};
use hlctrl_priv::proto::{ErrorKind, HelperError};

use super::*;
use crate::approval::ProposalMode;
use crate::proposals::dispatch::{self, Outcome};

/// The executor of approved proposals, on this module's fixture.
mod replay;

/// The owner's dashboard, on this module's fixture.
mod dashboard;

/// Cool-off, sync, resolve, the flap guard and search, on this module's
/// fixture.
mod settle;

const NODE: &str = "nodeA";
const PROJECT: &str = "jellyfin";

/// Every op the proposable tools perform on `jellyfin`, each propose-only,
/// and the proposal ops on the global scope.
fn propose_spec() -> Value {
    let ops = [
        "compose.restart",
        "compose.up",
        "compose.down",
        "compose.oneshot",
        "compose.job",
        "job.remove",
        "docker.exec",
        "docker.copy_in",
    ];
    let approval: serde_json::Map<String, Value> = ops
        .iter()
        .map(|o| (o.to_string(), json!("propose")))
        .collect();
    let k3s = [
        "kube.apply",
        "kube.scale",
        "kube.remove",
        "kube.exec",
        "kube.copy_in",
        "kube.pull",
        "kube.create",
        "kube.build",
        "kube.job",
        "kube.job_remove",
    ];
    let k3s_approval: serde_json::Map<String, Value> = k3s
        .iter()
        .map(|o| (o.to_string(), json!("propose")))
        .collect();
    json!({"allow": [
        {"ops": ops, "target": {"type": "project", "node": NODE, "project": PROJECT},
         "approval": approval},
        {"ops": k3s, "target": {"type": "namespace", "node": NODE, "namespace": "media"},
         "approval": k3s_approval},
        {"ops": ["compose.start", "compose.rebuild"], "target": {"type": "project", "node": NODE, "project": PROJECT}},
        {"ops": ["proposal.create", "proposal.list", "proposal.read", "proposal.sync",
                 "proposal.resolve", "proposal.search"],
         "target": {"type": "global"}},
    ]})
}

/// A grant `label` with `spec`, minted in `store` (a proposal names its
/// grant's row).
async fn mint(store: &Arc<store::Store>, label: &str, spec: Value) -> Principal {
    let minted = grants::GrantStore::new(Arc::clone(store))
        .create(grants::NewGrant {
            label: grants::GrantLabel::parse(label).unwrap(),
            spec: serde_json::from_value(spec).expect("spec"),
            expires_at: Some(jiff::Timestamp::now() + jiff::SignedDuration::from_hours(1)),
            created_by: "operator".into(),
        })
        .await
        .expect("mint");
    Principal::Grant(Arc::new(minted.grant))
}

fn operator() -> Principal {
    Principal::Operator {
        credential: principal::OperatorCredential::Unauthenticated,
        sub: None,
        client_id: None,
    }
}

/// A server whose helper lists `rows` for every exact filter and answers
/// every mutating op the proposable tools send by recording and refusing
/// it, with a state store and `proposals` set to `yaml`.
struct Fixture {
    _dir: tempfile::TempDir,
    _state: tempfile::TempDir,
    server: HomelabServer,
    h: FakeHelper,
    /// A grant of [`propose_spec`], labelled `courier alerts`.
    grant: Principal,
    /// Another grant of the same spec.
    other: Principal,
    /// The containers `docker.ps` lists; a test changes them to move the
    /// world under a proposal.
    rows: Arc<std::sync::Mutex<Vec<ContainerRow>>>,
}

async fn fixture_with(yaml: &str) -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    write_inventory(
        dir.path(),
        &format!(
            "nodes:\n{}    kubernetes: true\n",
            zfs_node_yaml(NODE, "nodea-host")
        ),
    );
    let rows = Arc::new(std::sync::Mutex::new(vec![
        compose_row(PROJECT, PROJECT),
        compose_row("other", "other"),
    ]));
    let listed = Arc::clone(&rows);
    let h = compose_helper(vec![]);
    h.on::<DockerPs, _>(move |p| {
        Ok(listed
            .lock()
            .unwrap()
            .iter()
            .filter(|r| match &p.filter {
                PsFilter::All => true,
                PsFilter::Project(n) => r.project.as_deref() == Some(n.as_str()),
                PsFilter::Service(n) => r.service.as_deref() == Some(n.as_str()),
                PsFilter::Name(n) => r.name == n.as_str(),
            })
            .cloned()
            .collect())
    });
    let refuse = || HelperError::new(ErrorKind::Internal, "a capture must not run this");
    h.on::<DockerExec, _>(move |_| Err(refuse()));
    h.on::<DockerCopyIn, _>(move |_| Err(refuse()));
    h.on::<ComposeOneshot, _>(move |_| Err(refuse()));
    h.on::<ComposeJobStart, _>(move |_| Err(refuse()));
    h.on::<DockerContainerRemove, _>(move |_| Err(refuse()));
    kube_write_edge::cluster(&h, kube_write_edge::plan(), false);
    let mut server = test_server(dir.path(), Arc::new(h.clone()));
    let state = tempfile::tempdir().expect("tempdir");
    let db = Arc::new(store::Store::open(state.path()).await.expect("open store"));
    let grant = mint(&db, "courier alerts", propose_spec()).await;
    let other = mint(&db, "other", propose_spec()).await;
    server.audit = Some(audit::AuditLog::new(Arc::clone(&db)));
    server.store = Some(db);
    server.policy = policy::SharedPolicy::new(policy::PolicyConfig::from_yaml(yaml).unwrap());
    Fixture {
        _dir: dir,
        _state: state,
        server,
        h,
        grant,
        other,
        rows,
    }
}

async fn fixture() -> Fixture {
    fixture_with("proposals: {}\n").await
}

impl Fixture {
    async fn propose(&self, who: &Principal, args: Value) -> Value {
        let Json(out) = principal::scope(
            who.clone(),
            self.server
                .homelab_propose(Parameters(serde_json::from_value(args).expect("args"))),
        )
        .await;
        out.0
    }

    async fn list(&self, who: &Principal, args: Value) -> Value {
        let Json(out) = principal::scope(
            who.clone(),
            self.server
                .homelab_proposal_list(Parameters(serde_json::from_value(args).expect("args"))),
        )
        .await;
        out.0
    }

    async fn get(&self, who: &Principal, id: &Value) -> Value {
        let Json(out) = principal::scope(
            who.clone(),
            self.server.homelab_proposal_get(Parameters(
                serde_json::from_value(json!({"id": id})).unwrap(),
            )),
        )
        .await;
        out.0
    }

    /// The mutating ops the helper was sent; one asked to say what it would
    /// do is none.
    fn mutations(&self) -> Vec<hlctrl_priv::proto::method::Method> {
        self.h
            .calls()
            .into_iter()
            .filter(|c| c.params["dry_run"] != true)
            .map(|c| c.method)
            .filter(|m| m.is_mutating())
            .collect()
    }

    async fn stored(&self) -> Vec<crate::proposals::Proposal> {
        self.server
            .proposal_store()
            .unwrap()
            .list(Default::default())
            .await
            .unwrap()
    }
}

fn restart_step() -> Value {
    json!({"tool": "homelab_compose",
           "args": {"service": PROJECT, "operation": "restart", "reason": "plex is wedged"}})
}

fn proposal(steps: Value) -> Value {
    json!({"steps": steps, "rationale": "the healthcheck has failed for 10 minutes",
           "priority": 50, "evidence": {"alert": "ContainerUnhealthy"}})
}

/// The happy path: the step is stored with the target it resolved to and
/// its digest, and nothing ran.
#[tokio::test]
async fn a_proposal_stores_its_captured_steps_and_runs_nothing() {
    let f = fixture().await;
    let out = f.propose(&f.grant, proposal(json!([restart_step()]))).await;
    assert_eq!(out["state"], "pending", "{out}");
    assert_eq!(out["deduped"], false, "{out}");
    assert_eq!(out["steps_changed"], false, "{out}");
    assert!(f.mutations().is_empty(), "{:?}", f.mutations());
    let stored = f.stored().await;
    assert_eq!(stored.len(), 1);
    let p = &stored[0];
    assert_eq!(json!(p.id), out["proposal_id"]);
    assert_eq!(p.source, "courier alerts", "the grant's label by default");
    let Principal::Grant(g) = &f.grant else {
        unreachable!()
    };
    assert_eq!(p.grant_id, g.id.as_str());
    assert_eq!(p.steps.len(), 1);
    let s = &p.steps[0];
    assert_eq!(s.tool, "homelab_compose");
    assert_eq!(s.args["operation"], "restart");
    assert!(s.digest.starts_with("sha256:"), "{}", s.digest);
    assert_eq!(s.resolved_target["node"], NODE, "{}", s.resolved_target);
    assert_eq!(
        s.resolved_target["project"], PROJECT,
        "{}",
        s.resolved_target
    );
    // The same call captures to the same digest.
    let again = f
        .propose(
            &f.grant,
            json!({"steps": [restart_step()], "rationale": "r", "priority": 1}),
        )
        .await;
    assert!(again.get("error").is_none(), "{again}");
    let stored = f.stored().await;
    assert_eq!(stored[0].steps[0].digest, stored[1].steps[0].digest);
}

/// THE invariant: a capture of every proposable tool stops before it acts.
/// A new proposable tool fails this test until it has a case here.
#[tokio::test]
async fn a_capture_of_every_proposable_tool_never_runs_it() {
    let reason = "the alert says so";
    let cases: Vec<(&str, Value)> = vec![
        (
            "homelab_compose",
            json!({"service": PROJECT, "operation": "restart", "reason": reason}),
        ),
        (
            "homelab_compose",
            json!({"service": PROJECT, "operation": "up", "reason": reason}),
        ),
        (
            "homelab_compose_remove",
            json!({"service": PROJECT, "operation": "down", "reason": reason}),
        ),
        (
            "homelab_compose_run",
            json!({"service": PROJECT, "compose_service": PROJECT, "argv": ["true"],
                   "reason": reason}),
        ),
        (
            "homelab_job_start",
            json!({"service": PROJECT, "compose_service": PROJECT, "argv": ["sleep", "1"],
                   "reason": reason}),
        ),
        (
            "homelab_job_remove",
            json!({"service": PROJECT, "job_id": "0123456789abcdef", "reason": reason}),
        ),
        (
            "homelab_docker_exec",
            json!({"service": PROJECT, "argv": ["true"], "reason": reason}),
        ),
        (
            "homelab_docker_copy_in",
            json!({"service": PROJECT, "path": "/tmp/x", "content": "hi", "reason": reason}),
        ),
        ("homelab_k3s_apply", json!({"app": "web", "reason": reason})),
        (
            "homelab_k3s_scale",
            json!({"workload": "media/web", "action": "restart", "reason": reason}),
        ),
        (
            "homelab_k3s_remove",
            json!({"app": "web", "reason": reason}),
        ),
        (
            "homelab_k3s_exec",
            json!({"pod": "media/web", "argv": ["true"], "reason": reason}),
        ),
        (
            "homelab_k3s_create",
            json!({"app": "blog", "namespace": "media", "image": "blog", "reason": reason}),
        ),
        (
            "homelab_k3s_pull",
            json!({"workload": "media/web", "reason": reason}),
        ),
        (
            "homelab_k3s_build",
            json!({"workload": "media/web", "service": PROJECT, "reason": reason}),
        ),
        (
            "homelab_k3s_copy_in",
            json!({"pod": "media/web", "path": "/tmp/x", "content": "hi", "reason": reason}),
        ),
        (
            "homelab_k3s_job_start",
            json!({"workload": "media/web", "argv": ["true"], "reason": reason}),
        ),
        (
            "homelab_k3s_job_remove",
            json!({"job": "media/web-job-1", "reason": reason}),
        ),
    ];
    let covered: std::collections::BTreeSet<&str> = cases.iter().map(|(t, _)| *t).collect();
    let proposable: std::collections::BTreeSet<&str> =
        approval::PROPOSABLE.iter().copied().collect();
    assert_eq!(covered, proposable, "every proposable tool has a case");
    for (tool, args) in cases {
        let f = fixture().await;
        let out = f
            .propose(&f.grant, proposal(json!([{"tool": tool, "args": args}])))
            .await;
        assert!(out.get("error").is_none(), "{tool}: {out}");
        assert!(f.mutations().is_empty(), "{tool}: {:?}", f.mutations());
        // Through the dispatcher directly: the call stops with the internal
        // error, and the sink holds its request.
        let sink = Arc::new(approval::CaptureSink::default());
        let answer = dispatch::dispatch(
            &f.server,
            f.grant.clone(),
            tool,
            args.as_object().unwrap().clone(),
            ProposalMode::Capture(Arc::clone(&sink)),
        )
        .await
        .expect("dispatch");
        match &answer {
            Outcome::Answered { body, .. } => {
                assert_eq!(body["error"], "proposal_captured", "{tool}: {body}")
            }
            other => panic!("{tool}: {other:?}"),
        }
        let req = sink.request().expect("captured");
        assert_eq!(req.tool, tool);
        assert!(sink.proposed(), "{tool}");
        assert!(f.mutations().is_empty(), "{tool}: {:?}", f.mutations());
        // Nor did it take a lock: `lock.session` is no mutation, but a
        // capture stops before a lock is opened.
        assert!(f.h.sessions().is_empty(), "{tool}: {:?}", f.h.sessions());
    }
}

/// Every proposable tool settles in its handler: a tool gated up front
/// would be captured before its target is resolved or authorized.
#[test]
fn every_proposable_tool_is_handler_gated() {
    for t in approval::PROPOSABLE {
        assert!(approval::HANDLER_GATED.contains(t), "{t}");
        assert!(ops::for_tool(t).is_some_and(|e| e.grantable), "{t}");
    }
}

/// A step out of the grant's scope refuses the whole proposal, even after
/// a good step, and nothing is stored or run.
#[tokio::test]
async fn an_out_of_scope_step_refuses_the_whole_proposal() {
    let f = fixture().await;
    let out = f
        .propose(
            &f.grant,
            proposal(json!([restart_step(),
                {"tool": "homelab_compose",
                 "args": {"service": "other", "operation": "restart", "reason": "r"}}])),
        )
        .await;
    assert_eq!(out["error"], "proposal_step_refused", "{out}");
    assert_eq!(out["data"]["step"], 1, "{out}");
    assert_eq!(out["data"]["reason"], "refused", "{out}");
    assert_eq!(out["data"]["cause"]["error"], "forbidden_by_grant", "{out}");
    assert!(f.stored().await.is_empty());
    assert!(f.mutations().is_empty());
}

/// A step with invalid arguments (here: a grant's change without a reason,
/// refused where every call passes) refuses the proposal.
#[tokio::test]
async fn an_invalid_step_refuses_the_proposal() {
    let f = fixture().await;
    let out = f
        .propose(
            &f.grant,
            proposal(json!([{"tool": "homelab_compose",
                             "args": {"service": PROJECT, "operation": "restart"}}])),
        )
        .await;
    assert_eq!(out["error"], "proposal_step_refused", "{out}");
    assert_eq!(out["data"]["cause"]["error"], "reason_required", "{out}");
    let unknown = f
        .propose(
            &f.grant,
            proposal(json!([{"tool": "homelab_compose",
                             "args": {"service": PROJECT, "operation": "explode", "reason": "r"}}])),
        )
        .await;
    assert_eq!(unknown["error"], "proposal_step_refused", "{unknown}");
    assert!(f.stored().await.is_empty());
}

/// Two steps, both captured, are stored in order.
#[tokio::test]
async fn a_multi_step_proposal_keeps_its_order() {
    let f = fixture().await;
    let out = f
        .propose(
            &f.grant,
            proposal(json!([
                {"tool": "homelab_docker_exec",
                 "args": {"service": PROJECT, "argv": ["/fix.sh"], "reason": "r"}},
                restart_step(),
            ])),
        )
        .await;
    assert!(out.get("error").is_none(), "{out}");
    let p = &f.stored().await[0];
    let tools: Vec<&str> = p.steps.iter().map(|s| s.tool.as_str()).collect();
    assert_eq!(tools, ["homelab_docker_exec", "homelab_compose"]);
    assert_ne!(p.steps[0].digest, p.steps[1].digest);
    assert!(f.mutations().is_empty());
}

/// A direct call of a propose-only op is refused `propose_only`, whether it
/// reaches the handler directly or through the service.
#[tokio::test]
async fn a_direct_call_of_a_propose_only_op_is_refused() {
    let f = fixture().await;
    let Json(out) = principal::scope(
        f.grant.clone(),
        f.server.homelab_compose(Parameters(
            serde_json::from_value(json!({"service": PROJECT, "operation": "restart",
                                          "reason": "r"}))
            .unwrap(),
        )),
    )
    .await;
    assert_eq!(out.0["error"], "propose_only", "{}", out.0);
    assert!(
        out.0["message"]
            .as_str()
            .unwrap()
            .contains("homelab_propose"),
        "{}",
        out.0
    );
    let answer = dispatch::dispatch(
        &f.server,
        f.grant.clone(),
        "homelab_compose",
        json!({"service": PROJECT, "operation": "restart", "reason": "r"})
            .as_object()
            .unwrap()
            .clone(),
        ProposalMode::None,
    )
    .await
    .expect("dispatch");
    match answer {
        Outcome::Answered { body, .. } => assert_eq!(body["error"], "propose_only", "{body}"),
        other => panic!("{other:?}"),
    }
    assert!(f.mutations().is_empty());
    assert!(
        f.h.calls_of(hlctrl_priv::proto::method::Method::ComposeRun)
            .is_empty()
    );
    // An op the grant has without `propose` runs as before.
    let Json(start) = principal::scope(
        f.grant.clone(),
        f.server.homelab_compose(Parameters(
            serde_json::from_value(json!({"service": PROJECT, "operation": "start",
                                          "reason": "r"}))
            .unwrap(),
        )),
    )
    .await;
    assert_eq!(start.0["ok"], true, "{}", start.0);
}

/// A step whose op the grant may call directly is not proposed.
#[tokio::test]
async fn a_step_the_grant_may_call_itself_is_refused() {
    let f = fixture().await;
    let out = f
        .propose(
            &f.grant,
            proposal(json!([{"tool": "homelab_compose",
                             "args": {"service": PROJECT, "operation": "start",
                                      "reason": "r"}}])),
        )
        .await;
    assert_eq!(out["error"], "proposal_step_refused", "{out}");
    assert_eq!(out["data"]["reason"], "not_propose_only", "{out}");
    assert!(f.stored().await.is_empty());
    assert!(f.mutations().is_empty());
}

/// A tool outside the proposable set is refused before anything is
/// captured, the proposal tools themselves included.
#[tokio::test]
async fn a_tool_that_cannot_be_proposed_is_refused() {
    let f = fixture().await;
    for tool in [
        "homelab_logs",
        "homelab_propose",
        "homelab_approve",
        "homelab_file_write",
    ] {
        let out = f
            .propose(&f.grant, proposal(json!([{"tool": tool, "args": {}}])))
            .await;
        assert_eq!(out["error"], "proposal_step_refused", "{tool}: {out}");
        assert_eq!(out["data"]["reason"], "not_proposable", "{tool}: {out}");
    }
    // The service refuses a capture of such a tool too, whoever sends it.
    let sink = Arc::new(approval::CaptureSink::default());
    let answer = dispatch::dispatch(
        &f.server,
        f.grant.clone(),
        "homelab_proposal_list",
        serde_json::Map::new(),
        ProposalMode::Capture(Arc::clone(&sink)),
    )
    .await
    .expect("dispatch");
    match answer {
        Outcome::Answered { body, .. } => assert_eq!(body["error"], "invalid_input", "{body}"),
        other => panic!("{other:?}"),
    }
    assert!(sink.request().is_none());
    assert!(f.stored().await.is_empty());
}

/// An operator cannot propose (the tool is a grant's), and the server
/// refuses a capture as an operator.
#[tokio::test]
async fn an_operator_does_not_propose() {
    let f = fixture().await;
    let out = f
        .propose(&operator(), proposal(json!([restart_step()])))
        .await;
    assert_eq!(out["error"], "not_a_grant", "{out}");
    let sink = Arc::new(approval::CaptureSink::default());
    let answer = dispatch::dispatch(
        &f.server,
        operator(),
        "homelab_compose",
        restart_step()["args"].as_object().unwrap().clone(),
        ProposalMode::Capture(Arc::clone(&sink)),
    )
    .await
    .expect("dispatch");
    match answer {
        Outcome::Answered { body, .. } => assert_eq!(body["error"], "invalid_input", "{body}"),
        other => panic!("{other:?}"),
    }
    assert!(f.mutations().is_empty());
}

/// A repeat of a pending (source, dedupe_key) updates it; other steps are
/// reported, not taken.
#[tokio::test]
async fn a_repeat_with_the_same_dedupe_key_updates_the_pending_proposal() {
    let f = fixture().await;
    let mut first = proposal(json!([restart_step()]));
    first["dedupe_key"] = json!("nodeA/jellyfin/unhealthy");
    let a = f.propose(&f.grant, first.clone()).await;
    let mut second = first.clone();
    second["rationale"] = json!("still failing");
    second["priority"] = json!(90);
    let b = f.propose(&f.grant, second).await;
    assert_eq!(b["proposal_id"], a["proposal_id"], "{b}");
    assert_eq!(b["deduped"], true, "{b}");
    assert_eq!(b["steps_changed"], false, "{b}");
    // The same op worded afresh (its `reason`) is not other steps.
    let mut reworded = first.clone();
    reworded["steps"] = json!([{"tool": "homelab_compose",
        "args": {"service": PROJECT, "operation": "restart", "reason": "worded afresh"}}]);
    let r = f.propose(&f.grant, reworded).await;
    assert_eq!(r["deduped"], true, "{r}");
    assert_eq!(r["steps_changed"], false, "{r}");
    let mut other = first.clone();
    other["steps"] = json!([{"tool": "homelab_compose",
                             "args": {"service": PROJECT, "operation": "up", "reason": "r"}}]);
    let c = f.propose(&f.grant, other).await;
    assert_eq!(c["deduped"], true, "{c}");
    assert_eq!(c["steps_changed"], true, "{c}");
    let stored = f.stored().await;
    assert_eq!(stored.len(), 1);
    assert_eq!(
        stored[0].rationale,
        "the healthcheck has failed for 10 minutes"
    );
    assert_eq!(
        stored[0].steps[0].args["operation"], "restart",
        "steps kept"
    );
    // Another grant naming the same source may not take the key over; under
    // its own source (its label, by default) the key is its own.
    let other_grant = f.other.clone();
    let mut taken = first.clone();
    taken["source"] = json!("courier alerts");
    let d = f.propose(&other_grant, taken).await;
    assert_eq!(d["error"], "proposal_key_held", "{d}");
    let e = f.propose(&other_grant, first).await;
    assert_eq!(e["deduped"], false, "{e}");
}

/// The per-grant rate cap refuses a creation past it.
#[tokio::test]
async fn the_rate_cap_refuses_a_creation_past_it() {
    let f = fixture_with("proposals:\n  rate_cap: 1\n").await;
    let a = f.propose(&f.grant, proposal(json!([restart_step()]))).await;
    assert!(a.get("error").is_none(), "{a}");
    let b = f.propose(&f.grant, proposal(json!([restart_step()]))).await;
    assert_eq!(b["error"], "proposal_rate_limited", "{b}");
    assert_eq!(b["cap"], 1, "{b}");
    assert_eq!(f.stored().await.len(), 1);
}

/// Values are checked before anything is captured.
#[tokio::test]
async fn bad_values_are_refused_before_any_capture() {
    let f = fixture().await;
    for (key, bad) in [
        ("rationale", json!("")),
        ("priority", json!(101)),
        ("dedupe_key", json!("has space")),
        ("source", json!(" padded")),
        ("steps", json!([])),
    ] {
        let mut p = proposal(json!([restart_step()]));
        p[key] = bad;
        let out = f.propose(&f.grant, p).await;
        assert_eq!(out["error"], "invalid_input", "{key}: {out}");
    }
    let too_many: Vec<Value> = (0..=crate::proposals::MAX_STEPS)
        .map(|_| restart_step())
        .collect();
    let out = f.propose(&f.grant, proposal(json!(too_many))).await;
    assert_eq!(out["error"], "invalid_input", "{out}");
    assert!(f.h.calls().is_empty(), "nothing was asked of the node");
}

/// The proposal mode comes from the server's own dispatch only: a request
/// over the wire that names a capture in its `_meta` is an ordinary call, so
/// a propose-only op is refused and nothing is captured.
#[tokio::test]
async fn a_request_cannot_select_a_proposal_mode() {
    use rmcp::transport::StreamableHttpService;
    use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
    use tower::ServiceExt;
    let f = fixture().await;
    let server = f.server.clone();
    let service = StreamableHttpService::new(
        move || Ok(server.clone()),
        Arc::new(NeverSessionManager::default()),
        http_config(&HostPolicy::Any),
    );
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
    "name": "homelab_compose",
    "arguments": {"service": PROJECT, "operation": "restart", "reason": "r"},
    "_meta": {
        "io.modelcontextprotocol/protocolVersion": dispatch::PROTOCOL,
        "io.modelcontextprotocol/clientInfo": {"name": "x", "version": "1"},
        "io.modelcontextprotocol/clientCapabilities": {},
        "proposalMode": "capture",
        "mode": {"Capture": {}},
        "ProposalMode": "Replay",
    }}});
    let mut req = axum::http::Request::builder()
        .method("POST")
        .uri("http://localhost/mcp")
        .header("Host", "localhost")
        .header("Accept", "application/json, text/event-stream")
        .header("Content-Type", "application/json")
        .header("MCP-Protocol-Version", dispatch::PROTOCOL)
        .header("Mcp-Method", "tools/call")
        .header("Mcp-Name", "homelab_compose")
        .header("X-Proposal-Mode", "capture")
        .body(axum::body::Body::from(body.to_string()))
        .unwrap();
    // What `/mcp/grant` inserts: the principal, and nothing else.
    req.extensions_mut().insert(f.grant.clone());
    let resp = service.oneshot(req).await.unwrap();
    let bytes = http_body_util::BodyExt::collect(resp.into_body())
        .await
        .unwrap()
        .to_bytes();
    let text = String::from_utf8_lossy(&bytes);
    assert!(text.contains("propose_only"), "{text}");
    assert!(!text.contains("proposal_captured"), "{text}");
    assert!(f.mutations().is_empty());
    assert!(f.stored().await.is_empty());
}

/// The tools exist only with an enabled `proposals` section and a store.
#[tokio::test]
async fn the_tools_are_hidden_unless_proposals_are_on() {
    let on = fixture().await;
    let g = on.grant.clone();
    for t in proposals::tools::TOOLS {
        assert!(on.server.tool_visibility(&g, t).is_ok(), "{t}");
    }
    assert!(
        on.server
            .tool_visibility(&operator(), "homelab_proposal_list")
            .is_ok()
    );
    assert!(
        on.server
            .tool_visibility(&operator(), "homelab_propose")
            .is_err()
    );
    for yaml in ["{}\n", "proposals:\n  enabled: false\n"] {
        let off = fixture_with(yaml).await;
        for t in proposals::tools::TOOLS {
            assert!(off.server.tool_visibility(&g, t).is_err(), "{yaml}: {t}");
            assert!(
                off.server.tool_visibility(&operator(), t).is_err(),
                "{yaml}: {t}"
            );
        }
    }
    let mut no_store = fixture().await;
    no_store.server.store = None;
    for t in proposals::tools::TOOLS {
        assert!(no_store.server.tool_visibility(&g, t).is_err(), "{t}");
    }
}

/// A grant reads its own grant's proposals; an operator reads every one.
#[tokio::test]
async fn a_grant_reads_only_its_own_proposals() {
    let f = fixture().await;
    let mine = f.propose(&f.grant, proposal(json!([restart_step()]))).await;
    let other_grant = f.other.clone();
    let theirs = f
        .propose(&other_grant, proposal(json!([restart_step()])))
        .await;
    let listed = f.list(&f.grant, json!({})).await;
    assert_eq!(listed["count"], 1, "{listed}");
    assert_eq!(listed["proposals"][0]["id"], mine["proposal_id"]);
    let all = f.list(&operator(), json!({})).await;
    assert_eq!(all["count"], 2, "{all}");
    let got = f.get(&f.grant, &mine["proposal_id"]).await;
    assert_eq!(got["proposal"]["id"], mine["proposal_id"], "{got}");
    assert_eq!(got["proposal"]["steps"][0]["tool"], "homelab_compose");
    let hidden = f.get(&f.grant, &theirs["proposal_id"]).await;
    assert_eq!(hidden["error"], "not_found", "{hidden}");
    let seen = f.get(&operator(), &theirs["proposal_id"]).await;
    assert_eq!(seen["proposal"]["id"], theirs["proposal_id"], "{seen}");
    // Filters: state, node and project read the stored steps.
    for (args, n) in [
        (json!({"state": "pending"}), 1),
        (json!({"state": "denied"}), 0),
        (json!({"node": NODE}), 1),
        (json!({"node": "elsewhere"}), 0),
        (json!({"project": PROJECT}), 1),
        (json!({"source": "nope"}), 0),
    ] {
        let out = f.list(&f.grant, args.clone()).await;
        assert_eq!(out["count"], n, "{args}: {out}");
    }
    let bad = f.list(&f.grant, json!({"state": "nope"})).await;
    assert_eq!(bad["error"], "invalid_input", "{bad}");
}

/// The audit row of a captured step keeps what it authorized and says it
/// did not run; the proposal call has its own row.
#[tokio::test]
async fn a_captured_step_is_audited_as_not_run() {
    let f = fixture().await;
    let out = f.propose(&f.grant, proposal(json!([restart_step()]))).await;
    assert!(out.get("error").is_none(), "{out}");
    let rows = f
        .server
        .audit_log()
        .unwrap()
        .list(audit::AuditQuery {
            tool: Some("homelab_compose".into()),
            limit: 10,
            ..Default::default()
        })
        .await
        .unwrap()
        .entries;
    assert_eq!(rows.len(), 1, "{rows:?}");
    let row = &rows[0].record;
    assert_eq!(row.decision, audit::AuditDecision::Allow, "{row:?}");
    assert_eq!(row.op.as_deref(), Some("compose.restart"), "{row:?}");
    assert_eq!(
        row.reason.as_deref(),
        Some("allow, captured for a proposal: not run"),
        "{row:?}"
    );
}

/// A preflight changes nothing, so it is no step.
#[tokio::test]
async fn a_preflight_is_not_proposed() {
    let f = fixture().await;
    let out = f
        .propose(
            &f.grant,
            proposal(json!([{"tool": "homelab_compose_remove",
                             "args": {"service": PROJECT, "operation": "down",
                                      "preflight": true, "reason": "r"}}])),
        )
        .await;
    assert_eq!(out["error"], "proposal_step_refused", "{out}");
    assert_eq!(out["data"]["reason"], "not_proposable", "{out}");
    assert!(f.h.calls().is_empty());
}
