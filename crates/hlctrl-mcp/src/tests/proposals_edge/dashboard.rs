//! The owner's proposals dashboard at its HTTP edge: who it admits, the
//! checks of a decision form, what an approval runs, and that agent text is
//! rendered inert. Each request goes through the whole dashboard router
//! (`tower::ServiceExt::oneshot`), the gate included.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use hlctrl_priv::proto::method::Method;
use tower::ServiceExt;

use super::*;
use crate::proposals::dashboard::{self as dash, CSP, Dashboard, ProxySecret};
use crate::proposals::{NewProposal, NewStep, ProposalState};

const SECRET: &str = "a-proxy-secret-of-at-least-32-bytes-0123";
const OWNER: &str = "owner";
const HOST: &str = "triage.example.org";
const ORIGIN: &str = "https://triage.example.org";
const BASE_YAML: &str = "proposals:\n  public_base_url: https://triage.example.org\n";

struct Dash {
    f: Fixture,
    app: axum::Router,
}

async fn dash_with(yaml: &str) -> Dash {
    let f = fixture_with(yaml).await;
    let app = app_of(&f);
    Dash { f, app }
}

async fn dash() -> Dash {
    dash_with(BASE_YAML).await
}

fn app_of(f: &Fixture) -> axum::Router {
    let d = Dashboard::new(&f.server, ProxySecret::new(SECRET).unwrap()).expect("a store");
    dash::router(d)
}

/// A response, read whole.
struct Resp {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: String,
}

/// A request as the proxy forwards the owner's browser: the secret, the
/// user, the public host and, on a POST, the public origin.
fn owner_req(method: &str, path: &str) -> axum::http::request::Builder {
    let b = Request::builder()
        .method(method)
        .uri(path)
        .header("x-hlctrl-proxy-secret", SECRET)
        .header("remote-user", OWNER)
        .header("host", HOST);
    if method == "POST" {
        b.header("origin", ORIGIN)
            .header("content-type", "application/x-www-form-urlencoded")
    } else {
        b
    }
}

/// Send `req` to `app`; every response, whatever it is, carries the
/// security headers.
async fn send(app: &axum::Router, req: Request<Body>) -> Resp {
    let res = app.clone().oneshot(req).await.expect("infallible");
    let status = res.status();
    let headers = res.headers().clone();
    let bytes = axum::body::to_bytes(res.into_body(), usize::MAX)
        .await
        .expect("body");
    let h = |n: &str| headers.get(n).map(|v| v.to_str().unwrap().to_string());
    assert_eq!(
        h("content-security-policy").as_deref(),
        Some(CSP),
        "{status}"
    );
    assert_eq!(h("x-frame-options").as_deref(), Some("DENY"));
    assert_eq!(h("x-content-type-options").as_deref(), Some("nosniff"));
    assert_eq!(h("referrer-policy").as_deref(), Some("same-origin"));
    assert_eq!(h("cache-control").as_deref(), Some("no-store"));
    Resp {
        status,
        headers,
        body: String::from_utf8(bytes.to_vec()).expect("UTF-8"),
    }
}

async fn get(app: &axum::Router, path: &str) -> Resp {
    send(app, owner_req("GET", path).body(Body::empty()).unwrap()).await
}

/// `form` posted as the owner.
async fn post(app: &axum::Router, path: &str, form: &str) -> Resp {
    send(
        app,
        owner_req("POST", path)
            .body(Body::from(form.to_string()))
            .unwrap(),
    )
    .await
}

/// The hidden `name` values of a page, in order (the approve form first).
fn hidden(body: &str, name: &str) -> Vec<String> {
    let marker = format!("name=\"{name}\" value=\"");
    body.match_indices(&marker)
        .map(|(i, _)| {
            let rest = &body[i + marker.len()..];
            rest[..rest.find('"').unwrap()].to_string()
        })
        .collect()
}

/// The approve and deny forms of proposal `id` as the page shows them:
/// `(approve_form, deny_form)`, each `token=..&revision=..`.
async fn forms(app: &axum::Router, id: i64) -> (String, String) {
    let page = get(app, &format!("/proposals/{id}")).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let tokens = hidden(&page.body, "token");
    let revs = hidden(&page.body, "revision");
    assert_eq!(tokens.len(), 2, "{}", page.body);
    assert_eq!(revs.len(), 2);
    (
        format!("token={}&revision={}", tokens[0], revs[0]),
        format!("token={}&revision={}", tokens[1], revs[1]),
    )
}

impl Dash {
    async fn proposed(&self, steps: Value) -> i64 {
        let out = self.f.propose(&self.f.grant, proposal(steps)).await;
        assert!(out.get("error").is_none(), "{out}");
        out["proposal_id"].as_i64().unwrap()
    }

    async fn state(&self, id: i64) -> ProposalState {
        self.read(id).await.state
    }

    async fn read(&self, id: i64) -> crate::proposals::Proposal {
        self.f
            .server
            .proposal_store()
            .unwrap()
            .get(id)
            .await
            .unwrap()
            .unwrap()
    }

    /// Wait (bounded) until `id` leaves `approved` and `executing`.
    async fn settled(&self, id: i64) -> crate::proposals::Proposal {
        for _ in 0..500 {
            let p = self.read(id).await;
            if p.state.is_final() {
                return p;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!("proposal {id} did not settle");
    }

    fn exec_succeeds(&self) {
        use hlctrl_priv::proto::docker_ops::ExecResult;
        use hlctrl_priv::proto::stream::STREAM_OUT;
        self.f
            .h
            .with_container_env(&[])
            .with_container_privileged(false);
        self.f.h.on_ctx::<DockerExec, _>(|ctx, _| {
            ctx.write_output(STREAM_OUT, b"fixed")?;
            Ok(ExecResult {
                exit_code: 0,
                timed_out: false,
                truncated: false,
                redactions: 0,
                scrub_incomplete: false,
            })
        });
    }

    /// Store a proposal directly (no propose-time validation): what the
    /// dashboard must render safely whatever an agent managed to store.
    async fn stored_raw(&self, rationale: &str, evidence: Value, args: Value) -> i64 {
        let grant = match &self.f.grant {
            Principal::Grant(g) => g.id.clone(),
            Principal::Operator { .. } => unreachable!(),
        };
        self.f
            .server
            .proposal_store()
            .unwrap()
            .create(
                NewProposal {
                    source: "courier\u{202e}evil".into(),
                    dedupe_key: Some("k\"><script>alert(1)</script>".into()),
                    grant_id: grant,
                    proposer: "courier alerts".into(),
                    rationale: rationale.into(),
                    evidence: Some(evidence),
                    priority: 10,
                    steps: vec![NewStep {
                        tool: "homelab_docker_exec<script>".into(),
                        args,
                        resolved_target: json!({"node": NODE}),
                        digest: "d".repeat(64),
                    }],
                },
                100,
            )
            .await
            .unwrap()
            .id
    }
}

fn exec_step() -> Value {
    json!({"tool": "homelab_docker_exec",
           "args": {"service": PROJECT, "argv": ["true"], "reason": "the fix"}})
}

/// A forged `Remote-User` without the proxy's secret, or with a wrong one,
/// is refused before anything is read, and nothing changes.
#[tokio::test]
async fn a_forged_remote_user_without_the_proxy_secret_is_refused() {
    let d = dash().await;
    let id = d.proposed(json!([restart_step()])).await;
    let (approve, _) = forms(&d.app, id).await;
    let bodies: Vec<Vec<(&str, &str)>> = vec![
        vec![("remote-user", OWNER)],
        vec![("remote-user", OWNER), ("x-hlctrl-proxy-secret", "wrong")],
        vec![
            ("remote-user", OWNER),
            ("x-hlctrl-proxy-secret", &SECRET[..SECRET.len() - 1]),
        ],
        vec![
            ("remote-user", OWNER),
            ("x-hlctrl-proxy-secret", SECRET),
            ("x-hlctrl-proxy-secret", SECRET),
        ],
    ];
    let mut seen = Vec::new();
    for headers in &bodies {
        for (method, path) in [
            ("GET", "/proposals".to_string()),
            ("GET", format!("/proposals/{id}")),
            ("POST", format!("/proposals/{id}/approve")),
            ("GET", "/nonexistent".to_string()),
            ("DELETE", format!("/proposals/{id}")),
        ] {
            let mut b = Request::builder()
                .method(method)
                .uri(&path)
                .header("host", HOST)
                .header("origin", ORIGIN)
                .header("content-type", "application/x-www-form-urlencoded");
            for (k, v) in headers {
                b = b.header(*k, *v);
            }
            let r = send(&d.app, b.body(Body::from(approve.clone())).unwrap()).await;
            assert_eq!(
                r.status,
                StatusCode::UNAUTHORIZED,
                "{method} {path} {headers:?}"
            );
            seen.push(r.body);
        }
    }
    assert!(seen.windows(2).all(|w| w[0] == w[1]), "{seen:?}");
    assert_eq!(d.state(id).await, ProposalState::Pending);
    assert!(d.f.mutations().is_empty());
}

/// With the secret, `Remote-User` must still be present once and valid;
/// every refusal reads the same.
#[tokio::test]
async fn the_secret_alone_is_not_a_user() {
    let d = dash().await;
    let long = "u".repeat(129);
    let cases: Vec<Vec<&str>> = vec![
        vec![],
        vec![""],
        vec!["own\ter"],
        vec![" owner"],
        vec!["owner "],
        vec![long.as_str()],
        vec![OWNER, OWNER],
    ];
    let mut bodies = Vec::new();
    for users in &cases {
        let mut b = Request::builder()
            .uri("/proposals")
            .header("x-hlctrl-proxy-secret", SECRET)
            .header("host", HOST);
        for u in users {
            b = b.header("remote-user", *u);
        }
        let r = send(&d.app, b.body(Body::empty()).unwrap()).await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{users:?}");
        bodies.push(r.body);
    }
    // Non-UTF-8 bytes are refused too.
    let r = send(
        &d.app,
        Request::builder()
            .uri("/proposals")
            .header("x-hlctrl-proxy-secret", SECRET)
            .header("host", HOST)
            .header(
                "remote-user",
                axum::http::HeaderValue::from_bytes(b"own\xffer").unwrap(),
            )
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    bodies.push(r.body);
    assert!(bodies.windows(2).all(|w| w[0] == w[1]), "{bodies:?}");
    // 128 characters is still a name.
    let ok = "u".repeat(128);
    let r = send(
        &d.app,
        Request::builder()
            .uri("/proposals")
            .header("x-hlctrl-proxy-secret", SECRET)
            .header("remote-user", ok.as_str())
            .header("host", HOST)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
}

/// The dashboard serves its own pages and nothing of the main listener.
#[tokio::test]
async fn the_dashboard_mounts_nothing_but_itself() {
    let d = dash().await;
    for path in [
        "/mcp",
        principal::GRANT_PATH,
        crate::liveness::LIVENESS_PATH,
        crate::audit::FORGE_LOG_PATH,
        "/healthz",
        "/webhook/gitea",
        "/.well-known/oauth-protected-resource",
    ] {
        for method in ["GET", "POST"] {
            let r = send(
                &d.app,
                owner_req(method, path).body(Body::from("{}")).unwrap(),
            )
            .await;
            assert_eq!(r.status, StatusCode::NOT_FOUND, "{method} {path}");
        }
    }
    let r = get(&d.app, "/").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.headers["location"], "/proposals");
    let css = get(&d.app, "/assets/dashboard.css").await;
    assert_eq!(css.status, StatusCode::OK);
    assert!(
        css.headers["content-type"]
            .to_str()
            .unwrap()
            .starts_with("text/css")
    );
    let list = get(&d.app, "/proposals").await;
    assert_eq!(list.status, StatusCode::OK);
    assert!(!list.body.contains("<script"), "{}", list.body);
}

/// With `public_base_url` set, only its host is served.
#[tokio::test]
async fn a_foreign_host_is_misdirected() {
    let d = dash().await;
    for host in [
        "evil.example.org",
        "triage.example.org.evil.com",
        "triage.example.org:8443",
    ] {
        let r = send(
            &d.app,
            Request::builder()
                .uri("/proposals")
                .header("x-hlctrl-proxy-secret", SECRET)
                .header("remote-user", OWNER)
                .header("host", host)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(r.status, StatusCode::MISDIRECTED_REQUEST, "{host}");
    }
    let r = send(
        &d.app,
        Request::builder()
            .uri("/proposals")
            .header("x-hlctrl-proxy-secret", SECRET)
            .header("remote-user", OWNER)
            .header("host", "TRIAGE.example.org")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
}

/// A decision's `Origin` must be the dashboard's: missing, `null` or
/// foreign is refused (no `Referer` fallback), and nothing is decided.
#[tokio::test]
async fn a_decision_needs_the_dashboards_origin() {
    let d = dash().await;
    let id = d.proposed(json!([restart_step()])).await;
    let (approve, _) = forms(&d.app, id).await;
    let path = format!("/proposals/{id}/approve");
    for origin in [
        None,
        Some("null"),
        Some("https://evil.example.org"),
        Some("http://triage.example.org"),
        Some("https://triage.example.org:8443"),
    ] {
        let mut b = Request::builder()
            .method("POST")
            .uri(&path)
            .header("x-hlctrl-proxy-secret", SECRET)
            .header("remote-user", OWNER)
            .header("host", HOST)
            .header("referer", "https://triage.example.org/proposals")
            .header("content-type", "application/x-www-form-urlencoded");
        if let Some(o) = origin {
            b = b.header("origin", o);
        }
        let r = send(&d.app, b.body(Body::from(approve.clone())).unwrap()).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{origin:?}");
    }
    assert_eq!(d.state(id).await, ProposalState::Pending);
    assert!(d.f.mutations().is_empty());
}

/// Without `public_base_url`, the origin must be the request's own
/// `http://<Host>`.
#[tokio::test]
async fn without_a_base_url_the_origin_is_the_requests_own() {
    let d = dash_with("proposals: {}\n").await;
    let id = d.proposed(json!([restart_step()])).await;
    let page = send(
        &d.app,
        Request::builder()
            .uri(format!("/proposals/{id}"))
            .header("x-hlctrl-proxy-secret", SECRET)
            .header("remote-user", OWNER)
            .header("host", "10.0.0.5:8081")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    let (t, r) = (hidden(&page.body, "token"), hidden(&page.body, "revision"));
    let form = format!("token={}&revision={}", t[1], r[1]);
    let deny = |origin: &'static str| {
        Request::builder()
            .method("POST")
            .uri(format!("/proposals/{id}/deny"))
            .header("x-hlctrl-proxy-secret", SECRET)
            .header("remote-user", OWNER)
            .header("host", "10.0.0.5:8081")
            .header("origin", origin)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(form.clone()))
            .unwrap()
    };
    let r = send(&d.app, deny("https://10.0.0.5:8081")).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = send(&d.app, deny("http://10.0.0.5:8081")).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(d.state(id).await, ProposalState::Denied);
}

/// The form token binds the user, the proposal, the action and the
/// revision shown; anything else is refused and nothing is decided.
#[tokio::test]
async fn a_decision_needs_its_own_form_token() {
    let d = dash().await;
    let id = d.proposed(json!([restart_step()])).await;
    let other = d.proposed(json!([exec_step()])).await;
    let (approve, deny) = forms(&d.app, id).await;
    let (other_approve, _) = forms(&d.app, other).await;
    let approve_path = format!("/proposals/{id}/approve");
    let token_of = |f: &str| f.split('&').next().unwrap().to_string();
    let rev_of = |f: &str| f.split('&').nth(1).unwrap().to_string();
    let cases = [
        // No token: the form is incomplete.
        (rev_of(&approve), StatusCode::BAD_REQUEST),
        // A token that is not hex, or is someone else's bytes.
        (
            format!("token=zz&{}", rev_of(&approve)),
            StatusCode::FORBIDDEN,
        ),
        (
            format!("token={}&{}", "0".repeat(64), rev_of(&approve)),
            StatusCode::FORBIDDEN,
        ),
        // The deny form's token on approve.
        (
            format!("{}&{}", token_of(&deny), rev_of(&approve)),
            StatusCode::FORBIDDEN,
        ),
        // Another proposal's form.
        (other_approve.clone(), StatusCode::FORBIDDEN),
        // The right token with another revision.
        (
            format!("{}&revision={}", token_of(&approve), "0".repeat(64)),
            StatusCode::FORBIDDEN,
        ),
        // An unknown field.
        (format!("{approve}&extra=1"), StatusCode::BAD_REQUEST),
    ];
    for (form, want) in cases {
        let r = post(&d.app, &approve_path, &form).await;
        assert_eq!(r.status, want, "{form}: {}", r.body);
    }
    // Another user's form, posted by a second user the proxy vouches for.
    let r = send(
        &d.app,
        Request::builder()
            .method("POST")
            .uri(&approve_path)
            .header("x-hlctrl-proxy-secret", SECRET)
            .header("remote-user", "someone-else")
            .header("host", HOST)
            .header("origin", ORIGIN)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(approve.clone()))
            .unwrap(),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(d.state(id).await, ProposalState::Pending);
    assert_eq!(d.state(other).await, ProposalState::Pending);
    assert!(d.f.mutations().is_empty());
}

/// A dedupe update while the page is open changes the revision: the form
/// the owner holds is refused with 409 and nothing is approved.
#[tokio::test]
async fn a_proposal_that_changed_under_the_page_is_refused() {
    let d = dash().await;
    let steps = json!([restart_step()]);
    let mut args = proposal(steps.clone());
    args["dedupe_key"] = json!("plex/unhealthy");
    let out = d.f.propose(&d.f.grant, args.clone()).await;
    let id = out["proposal_id"].as_i64().unwrap();
    let (approve, deny) = forms(&d.app, id).await;
    args["rationale"] = json!("a different story now");
    let again = d.f.propose(&d.f.grant, args).await;
    assert_eq!(again["proposal_id"].as_i64(), Some(id), "{again}");
    for (path, form) in [("approve", &approve), ("deny", &deny)] {
        let r = post(&d.app, &format!("/proposals/{id}/{path}"), form).await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{path}");
        assert!(r.body.contains("changed, reload"), "{}", r.body);
    }
    assert_eq!(d.state(id).await, ProposalState::Pending);
    assert!(d.f.mutations().is_empty());
    // The reloaded page decides.
    let (approve, _) = forms(&d.app, id).await;
    let r = post(&d.app, &format!("/proposals/{id}/approve"), &approve).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
}

/// The executor's own check: a revision that no longer holds when the state
/// is swapped refuses the decision (the store compares in the same call).
#[tokio::test]
async fn the_revision_is_checked_with_the_state_swap() {
    let d = dash().await;
    let id = d.proposed(json!([restart_step()])).await;
    let ex = d.f.server.proposal_executor().unwrap();
    let e = ex
        .approve_seen(id, OWNER, Some("0".repeat(64)))
        .await
        .unwrap_err();
    assert!(
        matches!(e, crate::proposals::executor::DecideError::Changed { .. }),
        "{e:?}"
    );
    let e = ex
        .deny_seen(id, OWNER, None, Some("0".repeat(64)))
        .await
        .unwrap_err();
    assert!(
        matches!(e, crate::proposals::executor::DecideError::Changed { .. }),
        "{e:?}"
    );
    assert_eq!(d.state(id).await, ProposalState::Pending);
}

/// An approval on the dashboard replays exactly the stored step, once,
/// through the real service and helper, audits the approver, fires the
/// events, and answers with a redirect to the proposal.
#[tokio::test]
async fn an_approval_runs_the_stored_steps_once() {
    use crate::proposals::executor::{ProposalEvent, ProposalEvents};
    #[derive(Default)]
    struct Heard(std::sync::Mutex<Vec<ProposalEvent>>);
    impl ProposalEvents for Heard {
        fn notify(&self, event: ProposalEvent, _: &crate::proposals::Proposal) {
            self.0.lock().unwrap().push(event);
        }
    }
    let mut f = fixture_with(BASE_YAML).await;
    let heard = Arc::new(Heard::default());
    f.server.proposal_events = heard.clone();
    let app = app_of(&f);
    let d = Dash { f, app };
    d.exec_succeeds();
    let id = d.proposed(json!([exec_step()])).await;
    let (approve, _) = forms(&d.app, id).await;
    let r = post(&d.app, &format!("/proposals/{id}/approve"), &approve).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(r.headers["location"], format!("/proposals/{id}"));
    let p = d.settled(id).await;
    assert_eq!(p.state, ProposalState::Done, "{p:?}");
    assert_eq!(p.decided_by.as_deref(), Some(OWNER));
    assert_eq!(d.f.mutations(), [Method::DockerExec]);
    // The same form again: decided already.
    let r = post(&d.app, &format!("/proposals/{id}/approve"), &approve).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(r.body.contains("Already decided"), "{}", r.body);
    assert_eq!(d.f.mutations(), [Method::DockerExec]);
    // The replay settles the state first and reports `Finished` after it, so the
    // state being final does not mean the owner has been told yet.
    for _ in 0..500 {
        if heard.0.lock().unwrap().contains(&ProposalEvent::Finished) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(
        *heard.0.lock().unwrap(),
        [
            ProposalEvent::Created,
            ProposalEvent::Approved,
            ProposalEvent::Finished
        ]
    );
    let rows =
        d.f.server
            .audit_log()
            .unwrap()
            .list(audit::AuditQuery {
                tool: Some("homelab_propose".into()),
                limit: 10,
                ..Default::default()
            })
            .await
            .unwrap()
            .entries;
    let approvals: Vec<_> = rows
        .iter()
        .map(|e| &e.record)
        .filter(|r| r.op.as_deref() == Some("approval"))
        .collect();
    assert_eq!(approvals.len(), 1, "{rows:?}");
    assert_eq!(approvals[0].approver.as_deref(), Some(OWNER));
    // A decided proposal's page offers no form, and shows the result.
    let page = get(&d.app, &format!("/proposals/{id}")).await;
    assert!(hidden(&page.body, "token").is_empty(), "{}", page.body);
    assert!(!page.body.contains("<form"), "{}", page.body);
    assert!(page.body.contains("can no longer be decided"));
}

/// Of an approval and a denial racing for one proposal, exactly one wins;
/// the other gets a clear page.
#[tokio::test]
async fn racing_decisions_have_one_winner() {
    let d = dash().await;
    let id = d.proposed(json!([restart_step()])).await;
    let (approve, deny) = forms(&d.app, id).await;
    let (approve_path, deny_path) = (
        format!("/proposals/{id}/approve"),
        format!("/proposals/{id}/deny"),
    );
    let (a, b) = tokio::join!(
        post(&d.app, &approve_path, &approve),
        post(&d.app, &deny_path, &deny),
    );
    let mut statuses = [a.status, b.status];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::SEE_OTHER, StatusCode::CONFLICT]);
    let loser = if a.status == StatusCode::CONFLICT {
        a
    } else {
        b
    };
    assert!(loser.body.contains("Already decided"), "{}", loser.body);
    let p = d.settled(id).await;
    assert!(
        matches!(p.state, ProposalState::Denied | ProposalState::Done),
        "{p:?}"
    );
}

/// A denial keeps its reason (a browser's CRLF as LF); an empty reason is
/// none; nothing runs.
#[tokio::test]
async fn a_denial_with_and_without_a_reason() {
    let d = dash().await;
    let with = d.proposed(json!([restart_step()])).await;
    let without = d.proposed(json!([exec_step()])).await;
    let (_, deny) = forms(&d.app, with).await;
    let r = post(
        &d.app,
        &format!("/proposals/{with}/deny"),
        &format!("{deny}&reason=not+now%0D%0Atry+later"),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let p = d.read(with).await;
    assert_eq!(p.state, ProposalState::Denied);
    assert_eq!(p.deny_reason.as_deref(), Some("not now\ntry later"));
    assert_eq!(p.decided_by.as_deref(), Some(OWNER));

    let (_, deny) = forms(&d.app, without).await;
    let r = post(
        &d.app,
        &format!("/proposals/{without}/deny"),
        &format!("{deny}&reason="),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let p = d.read(without).await;
    assert_eq!(p.state, ProposalState::Denied);
    assert_eq!(p.deny_reason, None);
    assert!(d.f.mutations().is_empty());

    // A reason past its limit is refused, not cut.
    let third = d.proposed(json!([restart_step()])).await;
    let (_, deny) = forms(&d.app, third).await;
    let r = post(
        &d.app,
        &format!("/proposals/{third}/deny"),
        &format!("{deny}&reason={}", "x".repeat(2001)),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body);
    // A reason at its limit in characters is accepted whatever those
    // characters weigh once form-encoded (a 4-byte character is 12 bytes).
    let emoji = "%F0%9F%98%80".repeat(2000);
    assert!(emoji.len() < dash::MAX_FORM_BYTES);
    let r = post(
        &d.app,
        &format!("/proposals/{third}/deny"),
        &format!("{deny}&reason={emoji}"),
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert_eq!(
        d.read(third).await.deny_reason,
        Some("\u{1F600}".repeat(2000))
    );
    let fourth = d.proposed(json!([restart_step()])).await;
    let (_, deny) = forms(&d.app, fourth).await;
    // A body past the form limit is refused before it is read.
    let r = post(
        &d.app,
        &format!("/proposals/{fourth}/deny"),
        &format!("{deny}&reason={}", "x".repeat(dash::MAX_FORM_BYTES)),
    )
    .await;
    assert_eq!(r.status, StatusCode::PAYLOAD_TOO_LARGE, "{}", r.body);
    assert_eq!(d.state(fourth).await, ProposalState::Pending);
}

/// A proposal that is not pending shows no form, and a decision posted for
/// it is refused.
#[tokio::test]
async fn a_decided_proposal_cannot_be_decided_again() {
    let d = dash().await;
    let id = d.proposed(json!([restart_step()])).await;
    let (approve, deny) = forms(&d.app, id).await;
    d.f.server
        .proposal_executor()
        .unwrap()
        .deny(id, OWNER, None)
        .await
        .unwrap();
    let page = get(&d.app, &format!("/proposals/{id}")).await;
    assert!(!page.body.contains("<form"), "{}", page.body);
    for (path, form) in [("approve", &approve), ("deny", &deny)] {
        let r = post(&d.app, &format!("/proposals/{id}/{path}"), form).await;
        assert_eq!(r.status, StatusCode::CONFLICT, "{path}");
    }
    assert_eq!(d.state(id).await, ProposalState::Denied);
    assert!(d.f.mutations().is_empty());
    // An unknown or malformed id is not found.
    for path in [
        "/proposals/999",
        "/proposals/0",
        "/proposals/-1",
        "/proposals/x",
    ] {
        assert_eq!(
            get(&d.app, path).await.status,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
}

/// `dashboard_users` admits only the users it lists; it is read per request.
#[tokio::test]
async fn the_user_allowlist_is_exact() {
    let d = dash_with(
        "proposals:\n  public_base_url: https://triage.example.org\n  dashboard_users: [owner]\n",
    )
    .await;
    assert_eq!(get(&d.app, "/proposals").await.status, StatusCode::OK);
    for user in ["Owner", "owner2", "someone"] {
        let r = send(
            &d.app,
            Request::builder()
                .uri("/proposals")
                .header("x-hlctrl-proxy-secret", SECRET)
                .header("remote-user", user)
                .header("host", HOST)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{user}");
    }
    // Remote-Groups grants nothing.
    let r = send(
        &d.app,
        Request::builder()
            .uri("/proposals")
            .header("x-hlctrl-proxy-secret", SECRET)
            .header("remote-user", "someone")
            .header("remote-groups", "admins,owner")
            .header("host", HOST)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

/// With proposals turned off in the policy in force, nothing is served past
/// the gate.
#[tokio::test]
async fn nothing_is_served_while_proposals_are_off() {
    let d = dash().await;
    d.f.server
        .policy
        .replace(policy::PolicyConfig::from_yaml("proposals:\n  enabled: false\n").unwrap());
    let r = get(&d.app, "/proposals").await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
}

/// Agent text is rendered inert: escaped, never markup, with bidi and
/// control characters shown as escapes, and a lookalike "Approve" in a
/// rationale is only text.
#[tokio::test]
async fn agent_text_is_rendered_inert() {
    let d = dash().await;
    let rationale = "<script>alert(1)</script>\"' onmouseover=alert(1) x=\"\n\
                     javascript:alert(1)\n\
                     <form method=post action=/proposals/1/approve><button class=approve>Approve\
                     </button></form>\n\
                     right-to-left \u{202e}gnp.exe and \u{2066}isolate\u{2069} and \u{1b}[31m";
    let evidence = json!({"html": "</pre><img src=x onerror=alert(1)>", "rtl": "\u{202e}",
                          "link": "javascript:alert(1)"});
    let args = json!({"argv": ["sh", "-c", "\"><script>alert(2)</script>"],
                      "service": PROJECT});
    let id = d.stored_raw(rationale, evidence, args).await;
    for path in [format!("/proposals/{id}"), "/proposals".to_string()] {
        let page = get(&d.app, &path).await;
        assert_eq!(page.status, StatusCode::OK, "{path}");
        let b = &page.body;
        assert!(!b.contains("<script"), "{path}: {b}");
        assert!(!b.contains("<img"), "{path}");
        assert!(!b.contains("<button class=approve"), "{path}");
        assert!(!b.contains("onmouseover=alert(1) x=\"\n"), "{path}");
        assert!(!b.contains('\u{202e}'), "{path}");
        assert!(!b.contains('\u{2066}'), "{path}");
        assert!(!b.contains('\u{1b}'), "{path}");
        assert!(!b.contains("href=\"javascript"), "{path}");
        assert!(b.contains("\\u{202e}"), "{path}");
    }
    let page = get(&d.app, &format!("/proposals/{id}")).await;
    let b = &page.body;
    assert!(b.contains("&lt;script&gt;alert(1)&lt;/script&gt;"), "{b}");
    assert!(b.contains("\\u{001b}[31m"), "{b}");
    assert!(b.contains("\\u{2066}isolate\\u{2069}"), "{b}");
    // Exactly the dashboard's two forms, and one button each.
    assert_eq!(b.matches("<form").count(), 2, "{b}");
    assert_eq!(b.matches("<button").count(), 2, "{b}");
    // Every `href` and form `action` is built from the id alone.
    for (i, _) in b
        .match_indices("href=\"")
        .chain(b.match_indices("action=\""))
    {
        let rest = &b[i..];
        let value = &rest[rest.find('"').unwrap() + 1..];
        let value = &value[..value.find('"').unwrap()];
        assert!(
            value.starts_with("/proposals") || value.starts_with("/assets/"),
            "{value}"
        );
        assert!(
            value
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "/._-".contains(c)),
            "{value}"
        );
    }
}

/// A value past the display limit is cut with an explicit marker.
#[tokio::test]
async fn a_huge_value_is_cut_visibly() {
    let d = dash().await;
    let huge = "y".repeat(dash::MAX_VALUE_BYTES + 5000);
    let id = d
        .stored_raw("short", json!({"blob": huge}), json!({"service": PROJECT}))
        .await;
    let page = get(&d.app, &format!("/proposals/{id}")).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("bytes omitted]"), "a cut is marked");
    assert!(page.body.len() < 4 * dash::MAX_VALUE_BYTES);
}

/// Arguments within the propose bound are shown whole even when their
/// pretty form would pass the display limit: no marker hides what runs.
#[tokio::test]
async fn arguments_within_the_propose_bound_are_never_cut() {
    let d = dash().await;
    let argv: Vec<String> = (0..12_000).map(|i| format!("a{}", i % 10)).collect();
    let args = json!({"service": PROJECT, "argv": argv});
    assert!(args.to_string().len() <= crate::proposals::tools::MAX_STEP_ARGS_BYTES);
    assert!(serde_json::to_string_pretty(&args).unwrap().len() > dash::MAX_VALUE_BYTES);
    let id = d.stored_raw("short", json!({}), args).await;
    let page = get(&d.app, &format!("/proposals/{id}")).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(!page.body.contains("bytes omitted"), "nothing is cut");
}

/// A resolved proposal is listed greyed out, and its page shows the log and,
/// for one whose condition cleared during its run, the note saying so;
/// agent-written text in either is escaped.
#[tokio::test]
async fn a_resolved_proposal_is_greyed_and_its_log_is_shown() {
    let d = dash().await;
    let mut p = proposal(json!([restart_step()]));
    p["dedupe_key"] = json!("k");
    let keyed = d.f.propose(&d.f.grant, p).await["proposal_id"]
        .as_i64()
        .unwrap();
    let out =
        d.f.resolve(
            &d.f.grant,
            json!({"dedupe_key": "k", "reason": "<script>alert(1)</script> is healthy"}),
        )
        .await;
    assert_eq!(out["resolved"], json!([keyed]), "{out}");
    let list = get(&d.app, "/proposals").await;
    assert_eq!(list.status, StatusCode::OK);
    assert!(
        list.body.contains("<tr class=\"dimmer\">"),
        "a resolved proposal is greyed: {}",
        list.body
    );
    let page = get(&d.app, &format!("/proposals/{keyed}")).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("<h2>Log</h2>"), "{}", page.body);
    assert!(
        !page.body.contains("<script>alert"),
        "escaped: {}",
        page.body
    );
    assert!(page.body.contains("&lt;script&gt;"), "{}", page.body);

    // One approved when its condition cleared says the run goes on.
    let mut run = proposal(json!([restart_step()]));
    run["dedupe_key"] = json!("run");
    let run = d.f.propose(&d.f.grant, run).await["proposal_id"]
        .as_i64()
        .unwrap();
    d.f.server
        .proposal_store()
        .unwrap()
        .transition(
            run,
            ProposalState::Pending,
            ProposalState::Approved,
            crate::proposals::Settle {
                decided_by: Some(OWNER.into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let out =
        d.f.resolve(
            &d.f.grant,
            json!({"dedupe_key": "run", "reason": "it came back"}),
        )
        .await;
    assert_eq!(out["running"], json!([run]), "{out}");
    let page = get(&d.app, &format!("/proposals/{run}")).await;
    assert!(
        page.body.contains("The run was not stopped"),
        "{}",
        page.body
    );
    assert!(page.body.contains("it came back"), "{}", page.body);
}

// ---- the networks a proposed removal takes ------------------------------

fn remove_step(operation: &str) -> Value {
    json!({"tool": "homelab_compose_remove",
           "args": {"service": PROJECT, "operation": operation, "reason": "retired"}})
}

/// `dash`, with project `other`'s stopped `idle` on the network `jellyfin`
/// owns, and a stopped container that cannot be inspected and whose name
/// holds markup.
async fn dash_with_stopped() -> Dash {
    use hlctrl_priv::proto::docker_ops::{
        ComposeNetworks, NetworkRow, NetworkSpec, NetworksReport, ProjectNetwork,
    };
    let d = dash().await;
    let stopped = |name: &str| ContainerRow {
        name: name.into(),
        state: "exited".into(),
        ..compose_row("other", "other")
    };
    let mut rows = d.f.rows.lock().unwrap();
    rows.extend([stopped("idle"), stopped("<b>bad</b>")]);
    drop(rows);
    d.f.h.on::<ComposeNetworks, _>(|_| {
        Ok(NetworksReport {
            ok: true,
            networks: vec![ProjectNetwork {
                key: "default".into(),
                name: "jellyfin_default".into(),
                external: false,
                rendered: NetworkSpec::default(),
                live: None,
            }],
            ..Default::default()
        })
    });
    d.f.h.with_networks(vec![NetworkRow {
        name: "jellyfin_default".into(),
        labels: [("com.docker.compose.project".into(), PROJECT.into())].into(),
        ..Default::default()
    }]);
    d.f.h
        .with_stopped_containers(&[("idle", &["jellyfin_default"], false)]);
    d
}

/// A pending `down` shows the owner the stopped containers that lose a
/// network, escaped, and can still be decided; the proposing grant reads none
/// of it, and nothing of it is stored.
#[tokio::test]
async fn a_proposed_down_names_the_stopped_containers_that_lose_a_network() {
    let d = dash_with_stopped().await;
    let id = d.proposed(json!([remove_step("down")])).await;
    let page = get(&d.app, &format!("/proposals/{id}")).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(
        page.body.contains(
            "stopped containers need network jellyfin_default and cannot start without it: idle"
        ),
        "{}",
        page.body
    );
    assert!(
        page.body.contains("not checked: &lt;b&gt;bad"),
        "{}",
        page.body
    );
    assert!(!page.body.contains("<b>"), "{}", page.body);
    assert!(d.f.mutations().is_empty(), "a page changes nothing");

    let seen = d.f.get(&d.f.grant, &json!(id)).await;
    assert!(seen.get("error").is_none(), "{seen}");
    let stored = format!("{seen}{:?}", d.f.stored().await);
    assert!(!stored.contains("jellyfin_default"), "{stored}");

    // What changed on the node since the page does not make the form stale.
    let (_, deny) = forms(&d.app, id).await;
    d.f.h.with_networks(vec![]);
    let denied = post(&d.app, &format!("/proposals/{id}/deny"), &deny).await;
    assert_eq!(denied.status, StatusCode::SEE_OTHER, "{}", denied.body);

    // A decided one is not read again.
    let reads = d.f.h.calls_of(Method::DockerNetworks).len();
    let page = get(&d.app, &format!("/proposals/{id}")).await;
    assert!(!page.body.contains("Networks it removes"), "{}", page.body);
    assert_eq!(d.f.h.calls_of(Method::DockerNetworks).len(), reads);
}

/// Nobody loses one: the page says so. A node that cannot be read is said
/// too, and the proposal can still be decided.
#[tokio::test]
async fn a_proposed_down_says_when_nobody_loses_a_network_or_it_is_not_known() {
    let d = dash_with_stopped().await;
    let id = d.proposed(json!([remove_step("down")])).await;
    d.f.h.with_networks(vec![]);
    let page = get(&d.app, &format!("/proposals/{id}")).await;
    let none = "No stopped container that is there when this step runs needs one.";
    assert!(page.body.contains(none), "{}", page.body);

    d.f.h.fail_connections(true);
    let page = get(&d.app, &format!("/proposals/{id}")).await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(page.body.contains("not checked: "), "{}", page.body);
    assert!(!page.body.contains(none), "{}", page.body);
    assert_eq!(hidden(&page.body, "token").len(), 2);
}

/// A step that removes no network asks the node nothing.
#[tokio::test]
async fn a_proposed_restart_reads_no_networks() {
    let d = dash_with_stopped().await;
    let id = d.proposed(json!([restart_step()])).await;
    let before = d.f.h.calls().len();
    let page = get(&d.app, &format!("/proposals/{id}")).await;
    assert!(!page.body.contains("Networks it removes"), "{}", page.body);
    assert_eq!(d.f.h.calls().len(), before);
}

/// A later step of the same proposal may never run, so what it would remove
/// still counts for an earlier one; what an earlier step removed does not.
#[tokio::test]
async fn each_proposed_removal_is_judged_after_the_steps_before_it() {
    let d = dash_with_stopped().await;
    let projects =
        [PROJECT, "other"].map(|p| json!({"type": "project", "node": NODE, "project": p}));
    let rule = |target: &Value| json!({"ops": ["compose.down"], "target": target, "approval": {"compose.down": "propose"}});
    let spec = json!({"allow": [rule(&projects[0]), rule(&projects[1]),
        {"ops": ["proposal.create"], "target": {"type": "global"}}]});
    let grant = mint(d.f.server.store.as_ref().unwrap(), "both", spec).await;
    let down = |service: &str| {
        json!({"tool": "homelab_compose_remove",
               "args": {"service": service, "operation": "down", "reason": "retired"}})
    };
    for (steps, named) in [
        (json!([down(PROJECT), down("other")]), true),
        (json!([down("other"), down(PROJECT)]), false),
    ] {
        let out = d.f.propose(&grant, proposal(steps)).await;
        assert!(out.get("error").is_none(), "{out}");
        let page = get(&d.app, &format!("/proposals/{}", out["proposal_id"])).await;
        assert_eq!(page.body.matches("Networks it removes").count(), 2);
        assert_eq!(
            page.body.contains("without it: idle"),
            named,
            "{}",
            page.body
        );
    }
}

/// A writer of the state clone that holds its guard keeps neither the page
/// nor the forms away.
#[tokio::test]
async fn a_held_state_guard_does_not_hold_the_page() {
    let d = dash_with_stopped().await;
    let id = d.proposed(json!([remove_step("down")])).await;
    let _held = d.f.server.state_guard.write().await;
    let path = format!("/proposals/{id}");
    let page = tokio::time::timeout(std::time::Duration::from_secs(20), get(&d.app, &path))
        .await
        .expect("the page comes back");
    assert!(
        page.body
            .contains("not checked: the inventory could not be read (no answer in time)"),
        "{}",
        page.body
    );
    assert_eq!(hidden(&page.body, "token").len(), 2);
}

/// `rmi` takes the networks as `down` does; `rm` takes none and reads none.
#[tokio::test]
async fn a_proposed_rmi_is_reported_and_an_rm_is_not() {
    let d = dash_with_stopped().await;
    let spec = json!({"allow": [
        {"ops": ["compose.rm", "compose.rmi"],
         "target": {"type": "project", "node": NODE, "project": PROJECT},
         "approval": {"compose.rm": "propose", "compose.rmi": "propose"}},
        {"ops": ["proposal.create"], "target": {"type": "global"}}]});
    let grant = mint(d.f.server.store.as_ref().unwrap(), "rm", spec).await;
    for (op, reported) in [("rmi", true), ("rm", false)] {
        let out =
            d.f.propose(&grant, proposal(json!([remove_step(op)])))
                .await;
        assert!(out.get("error").is_none(), "{out}");
        let before = d.f.h.calls().len();
        let page = get(&d.app, &format!("/proposals/{}", out["proposal_id"])).await;
        assert_eq!(
            page.body.contains("without it: idle"),
            reported,
            "{op}: {}",
            page.body
        );
        assert_eq!(d.f.h.calls().len() > before, reported, "{op}");
    }
}
