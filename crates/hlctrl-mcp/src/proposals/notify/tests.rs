use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::Router;
use axum::body::Body;
use axum::extract::State;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use jiff::Timestamp;
use serde_json::{Value, json};

use super::*;
use crate::grants::GrantId;
use crate::policy::PolicyConfig;
use crate::proposals::{NewProposal, NewStep, Settle, Step, StepState};
use crate::store::{Store, StoreError};

const KEY: &str = "0123456789abcdef0123456789abcdef";

// ---------------------------------------------------------------------------
// A receiver on 127.0.0.1
// ---------------------------------------------------------------------------

struct Received {
    path: String,
    headers: HeaderMap,
    body: Vec<u8>,
}

#[derive(Default)]
struct Srv {
    log: Mutex<Vec<Received>>,
    /// The status of each request to a plain path, in order; the last one
    /// repeats; an empty script answers 200.
    script: Mutex<VecDeque<u16>>,
    last: Mutex<Option<u16>>,
}

impl Srv {
    fn hits(&self) -> usize {
        self.log.lock().unwrap().len()
    }

    fn paths(&self) -> Vec<String> {
        self.log
            .lock()
            .unwrap()
            .iter()
            .map(|r| r.path.clone())
            .collect()
    }

    fn json(&self, i: usize) -> Value {
        serde_json::from_slice(&self.log.lock().unwrap()[i].body).unwrap()
    }
}

async fn handle(State(s): State<Arc<Srv>>, req: Request<Body>) -> Response {
    let path = req.uri().path().to_string();
    let headers = req.headers().clone();
    let body = axum::body::to_bytes(req.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    s.log.lock().unwrap().push(Received {
        path: path.clone(),
        headers,
        body,
    });
    if path.ends_with("/hang") {
        std::future::pending::<()>().await;
    }
    if path.ends_with("/redir") {
        return (StatusCode::FOUND, [("location", "/elsewhere")]).into_response();
    }
    let status = {
        let mut script = s.script.lock().unwrap();
        let mut last = s.last.lock().unwrap();
        if let Some(next) = script.pop_front() {
            *last = Some(next);
        }
        last.unwrap_or(200)
    };
    StatusCode::from_u16(status).unwrap().into_response()
}

async fn serve(script: &[u16]) -> (SocketAddr, Arc<Srv>) {
    let srv = Arc::new(Srv::default());
    *srv.script.lock().unwrap() = script.iter().copied().collect();
    let app = Router::new().fallback(handle).with_state(Arc::clone(&srv));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (addr, srv)
}

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

fn policy_yaml(addr: SocketAddr) -> String {
    format!(
        "proposals:\n  public_base_url: https://triage.example.org/\n  callback_allowlist:\n    - http://{addr}/hooks/\n  callbacks:\n    triage: http://{addr}/hooks/cb\n"
    )
}

struct Harness {
    notifier: ProposalNotifier,
    policy: SharedPolicy,
    store: ProposalStore,
    srv: Arc<Srv>,
    addr: SocketAddr,
    _dir: tempfile::TempDir,
}

impl Harness {
    /// A notifier whose Matrix URL is the receiver's `matrix_path` and whose
    /// callback goes to `/hooks/cb`, retrying fast.
    async fn new(script: &[u16], matrix_path: Option<&str>, secret: Option<&str>) -> Self {
        let (addr, srv) = serve(script).await;
        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(Store::open(dir.path()).await.unwrap());
        db.call(|c| {
            c.execute(
                "INSERT INTO grants (id, label, token_sha256, spec, created_at, created_by) \
                 VALUES ('grt_00000000000000aa', 'g', 'g', '{}', 0, 'op')",
                [],
            )?;
            c.execute(
                "INSERT INTO grants (id, label, token_sha256, spec, created_at, created_by) \
                 VALUES ('grt_00000000000000bb', 'other', 'o', '{}', 0, 'op')",
                [],
            )?;
            Ok::<_, StoreError>(())
        })
        .await
        .unwrap();
        let store = ProposalStore::new(db);
        let policy = SharedPolicy::new(PolicyConfig::from_yaml(&policy_yaml(addr)).unwrap());
        let notifier = ProposalNotifier::new(
            policy.clone(),
            store.clone(),
            matrix_path.map(|p| format!("http://{addr}{p}")),
            secret.map(str::to_string),
        )
        .unwrap()
        .with_retry(3, Duration::from_millis(5));
        Self {
            notifier,
            policy,
            store,
            srv,
            addr,
            _dir: dir,
        }
    }

    fn inner(&self) -> &Inner {
        &self.notifier.inner
    }
}

fn ts() -> Timestamp {
    Timestamp::from_second(1_800_000_000).unwrap()
}

fn proposal(id: i64, state: ProposalState) -> Proposal {
    Proposal {
        id,
        source: "triage".into(),
        dedupe_key: Some("web-oom".into()),
        grant_id: "grt_00000000000000aa".into(),
        proposer: "grant:x".into(),
        rationale: "restart web".into(),
        evidence: Some(json!({"log": "EVIDENCE-LEAK"})),
        priority: 5,
        state,
        failed_step: None,
        decided_by: Some("owner".into()),
        decided_at: Some(ts()),
        deny_reason: None,
        result: Some(json!({"outcome": "done"})),
        created_at: ts(),
        updated_at: ts(),
        condition_cleared: None,
        log: Vec::new(),
        steps: vec![Step {
            idx: 0,
            tool: "homelab_compose".into(),
            args: json!({"service": "ARG-LEAK"}),
            resolved_target: json!({}),
            digest: "d".into(),
            state: StepState::Done,
            result: Some(json!({"ok": true})),
        }],
    }
}

fn verify(key: &[u8], timestamp: &str, body: &[u8], header: &str) -> bool {
    let Some(hex_sig) = header.strip_prefix("sha256=") else {
        return false;
    };
    let Ok(sig) = hex::decode(hex_sig) else {
        return false;
    };
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.update(timestamp.as_bytes());
    mac.update(b".");
    mac.update(body);
    mac.verify_slice(&sig).is_ok()
}

#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogBuf {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogBuf {
    type Writer = LogBuf;
    fn make_writer(&'a self) -> LogBuf {
        self.clone()
    }
}

impl LogBuf {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

fn capture_logs() -> (LogBuf, tracing::subscriber::DefaultGuard) {
    let logs = LogBuf::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(logs.clone())
        .with_ansi(false)
        // This crate's own events: the HTTP stack's debug logs name the
        // host it connects to, a deployment's `RUST_LOG` decides on those.
        .with_env_filter(tracing_subscriber::EnvFilter::new("hlctrl_mcp=trace"))
        .finish();
    (logs, tracing::subscriber::set_default(subscriber))
}

// ---------------------------------------------------------------------------
// Signing
// ---------------------------------------------------------------------------

/// The scheme is `HMAC-SHA256(key, "<timestamp>.<body>")`, hex, `sha256=`
/// prefixed. The vector was made with `openssl dgst -sha256 -hmac`.
#[test]
fn the_signature_matches_a_known_vector() {
    assert_eq!(
        signature(KEY.as_bytes(), 1_700_000_000, br#"{"id":1}"#),
        "sha256=d6989efa5d36e098e7cd61bcf899746c0d8e82e6a6092b9b76579c2efd9729bf"
    );
}

#[test]
fn a_receiver_verifies_what_the_sender_signs_and_nothing_altered() {
    let body = br#"{"id":7,"outcome":"done"}"#;
    let sig = signature(KEY.as_bytes(), 1_800_000_000, body);
    assert!(verify(KEY.as_bytes(), "1800000000", body, &sig));
    assert!(
        !verify(KEY.as_bytes(), "1800000001", body, &sig),
        "timestamp"
    );
    assert!(!verify(KEY.as_bytes(), "1800000000", b"{}", &sig), "body");
    assert!(!verify(
        b"another key another key another!",
        "1800000000",
        body,
        &sig
    ));
    assert!(
        !verify(KEY.as_bytes(), "1800000000", body, &sig[7..]),
        "prefix"
    );
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_channel_without_its_secret_is_off_and_sends_nothing() {
    let h = Harness::new(&[], None, None).await;
    assert!(!h.notifier.matrix_enabled());
    assert!(!h.notifier.callback_enabled());
    let p = proposal(1, ProposalState::Done);
    for e in [
        ProposalEvent::Created,
        ProposalEvent::Denied,
        ProposalEvent::Finished,
    ] {
        h.notifier.notify(e, &p);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(h.srv.hits(), 0);

    // One channel on leaves the other off.
    let h = Harness::new(&[], Some("/matrix"), None).await;
    assert!(h.notifier.matrix_enabled() && !h.notifier.callback_enabled());
    h.notifier
        .notify(ProposalEvent::Finished, &proposal(1, ProposalState::Done));
    wait_for(&h.srv, 1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(h.srv.paths(), ["/matrix"], "no callback without a secret");
}

#[tokio::test]
async fn a_bad_secret_is_refused_without_naming_its_value() {
    let h = Harness::new(&[], None, None).await;
    let bad_url = "ftp://user:hunter2@hook.example/secret-token";
    let err = ProposalNotifier::new(
        h.policy.clone(),
        h.store.clone(),
        Some(bad_url.to_string()),
        None,
    )
    .unwrap_err();
    assert!(matches!(err, NotifyConfigError::MatrixUrl));
    let text = format!("{err} {err:?}");
    assert!(
        !text.contains("hunter2") && !text.contains("secret-token"),
        "{text}"
    );
    assert!(text.contains(MATRIX_URL_VAR));

    let err = ProposalNotifier::new(
        h.policy.clone(),
        h.store.clone(),
        None,
        Some("short-key".into()),
    )
    .unwrap_err();
    assert!(matches!(err, NotifyConfigError::SecretTooShort));
    let text = format!("{err} {err:?}");
    assert!(!text.contains("short-key"), "{text}");

    // Blank counts as absent.
    let n = ProposalNotifier::new(
        h.policy.clone(),
        h.store.clone(),
        Some("  ".into()),
        Some("\n".into()),
    )
    .unwrap();
    assert!(!n.matrix_enabled() && !n.callback_enabled());
    // The debug form shows neither secret.
    let n = ProposalNotifier::new(
        h.policy.clone(),
        h.store.clone(),
        Some("http://hook.example/secret-token".into()),
        Some(KEY.into()),
    )
    .unwrap();
    let text = format!("{n:?}");
    assert!(
        !text.contains("secret-token") && !text.contains(KEY),
        "{text}"
    );
}

// ---------------------------------------------------------------------------
// Matrix
// ---------------------------------------------------------------------------

async fn wait_for(srv: &Srv, hits: usize) {
    let end = Instant::now() + Duration::from_secs(5);
    while srv.hits() < hits {
        assert!(
            Instant::now() < end,
            "waited for {hits} request(s), saw {}",
            srv.hits()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn a_new_proposal_is_posted_to_matrix_with_a_link_and_no_payload() {
    let h = Harness::new(&[], Some("/matrix-hook"), None).await;
    let mut p = proposal(12, ProposalState::Pending);
    p.rationale = "line one\n\u{1b}[31mred\u{1b}[0m @room [click](http://evil) <b>x</b>".into();
    h.notifier.notify(ProposalEvent::Created, &p);
    wait_for(&h.srv, 1).await;

    let log = h.srv.log.lock().unwrap();
    assert_eq!(log[0].path, "/matrix-hook");
    assert_eq!(log[0].headers["content-type"], "application/json");
    assert!(
        log[0].headers.get(SIGNATURE_HEADER).is_none(),
        "the Matrix post is not a signed callback"
    );
    let body: Value = serde_json::from_slice(&log[0].body).unwrap();
    assert_eq!(body.as_object().unwrap().len(), 1, "only `text`: {body}");
    let text = body["text"].as_str().unwrap();
    assert!(
        text.starts_with("New proposal #12 from triage (priority 5, 1 step): "),
        "{text}"
    );
    assert!(
        text.ends_with(" https://triage.example.org/proposals/12"),
        "{text}"
    );
    assert!(!text.chars().any(|c| c.is_control()), "{text:?}");
    assert!(!text.contains("@room"), "{text:?}");
    assert!(!text.contains("[click]") && !text.contains('<'), "{text:?}");
    for leak in ["ARG-LEAK", "EVIDENCE-LEAK", "homelab_compose"] {
        assert!(!text.contains(leak), "{leak} in {text}");
    }
}

#[test]
fn outcome_messages_name_the_state_and_carry_the_link() {
    let say = |event, p: &Proposal| matrix_text(event, p, Some("https://t.example/proposals/3"));
    let p = proposal(3, ProposalState::Done);
    assert_eq!(
        say(ProposalEvent::Finished, &p).unwrap(),
        "Proposal #3 from triage ran and succeeded: restart web https://t.example/proposals/3"
    );
    let mut failed = proposal(3, ProposalState::Failed);
    failed.failed_step = Some(1);
    assert!(
        say(ProposalEvent::Finished, &failed)
            .unwrap()
            .contains("failed at step 1")
    );
    assert!(
        say(
            ProposalEvent::Finished,
            &proposal(3, ProposalState::Interrupted)
        )
        .unwrap()
        .contains("interrupted")
    );
    assert!(
        say(ProposalEvent::Denied, &proposal(3, ProposalState::Denied))
            .unwrap()
            .contains("was denied")
    );
    assert!(
        say(ProposalEvent::Expired, &proposal(3, ProposalState::Expired))
            .unwrap()
            .contains("expired")
    );
    assert_eq!(
        say(ProposalEvent::Approved, &p),
        None,
        "an approval is not an end"
    );
    // No link without a public_base_url.
    assert!(
        !matrix_text(ProposalEvent::Created, &p, None)
            .unwrap()
            .contains("http")
    );
}

#[test]
fn a_resolution_and_a_reopening_are_announced_to_matrix() {
    let mut p = proposal(3, ProposalState::Resolved);
    p.result = Some(json!({"reason": "whoami running again since 14:08 <b>@room</b>"}));
    let said = matrix_text(
        ProposalEvent::Resolved,
        &p,
        Some("https://t.example/proposals/3"),
    )
    .unwrap();
    assert!(
        said.starts_with("Proposal #3 from triage resolved on its own: whoami running again"),
        "{said}"
    );
    assert!(said.ends_with("https://t.example/proposals/3"), "{said}");
    // The reason is agent text: no markup, no @room.
    assert!(!said.contains('<') && !said.contains("@room"), "{said}");
    // Without a reason on the result there is still a message.
    p.result = None;
    assert!(
        matrix_text(ProposalEvent::Resolved, &p, None)
            .unwrap()
            .contains("resolved on its own")
    );
    let reopened = matrix_text(
        ProposalEvent::Reopened,
        &proposal(3, ProposalState::Pending),
        None,
    )
    .unwrap();
    assert!(
        reopened.starts_with("Reopened proposal #3 from triage"),
        "{reopened}"
    );
    assert!(reopened.contains("restart web"), "{reopened}");
}

/// A resolution and a reopening are Matrix notices only: the source that
/// reported the clearing is not called back, nor is it called for a
/// reopening.
#[tokio::test]
async fn a_resolution_and_a_reopening_post_to_matrix_and_never_call_back() {
    let callbacks = Harness::new(&[], None, Some(KEY)).await;
    callbacks.notifier.notify(
        ProposalEvent::Resolved,
        &proposal(1, ProposalState::Resolved),
    );
    callbacks.notifier.notify(
        ProposalEvent::Reopened,
        &proposal(1, ProposalState::Pending),
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(callbacks.srv.hits(), 0);

    let matrix = Harness::new(&[], Some("/matrix"), None).await;
    matrix.notifier.notify(
        ProposalEvent::Resolved,
        &proposal(1, ProposalState::Resolved),
    );
    matrix.notifier.notify(
        ProposalEvent::Reopened,
        &proposal(1, ProposalState::Pending),
    );
    wait_for(&matrix.srv, 2).await;
}

#[test]
fn agent_text_is_cut_and_stripped() {
    let long = "x".repeat(5000);
    let out = clean(&long, MAX_TEXT_CHARS);
    assert_eq!(out.chars().count(), MAX_TEXT_CHARS);
    assert!(out.ends_with('…'));

    assert_eq!(clean("a\u{0}b\u{7}c\r\nd\te", 100), "a b c d e");
    assert_eq!(clean("  spaced   out  ", 100), "spaced out");
    // Bidi override and zero-width characters are not kept.
    assert_eq!(clean("a\u{202e}b\u{200b}c", 100), "a b c");
    // No markup or mention survives.
    let out = clean("@room *bold* [l](u) <i>", 100);
    assert!(
        !out.contains("@room") && !out.contains('*') && !out.contains('[') && !out.contains('<')
    );
    assert!(out.contains("@\u{200b}room"));
    // A multi-byte character is never split.
    assert_eq!(clean("ééééé", 3), "éé…");
}

// ---------------------------------------------------------------------------
// Callback
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_terminal_outcome_is_posted_signed_with_the_history() {
    let h = Harness::new(&[], None, Some(KEY)).await;
    // Two earlier denied proposals of the incident, then the one that ends.
    let make_as = |grant: &str, rationale: &str| NewProposal {
        source: "triage".into(),
        dedupe_key: Some("web-oom".into()),
        grant_id: GrantId::parse(grant).unwrap(),
        proposer: "grant:x".into(),
        rationale: rationale.into(),
        evidence: None,
        priority: 1,
        steps: vec![NewStep {
            tool: "homelab_compose".into(),
            args: json!({"service": "web"}),
            resolved_target: json!({}),
            digest: "d".into(),
        }],
    };
    let make = |rationale: &str| make_as("grt_00000000000000aa", rationale);
    // Another grant's proposal of the same source and key comes first: the
    // callback of the grant that ends below must not carry it.
    let theirs = h
        .store
        .create(make_as("grt_00000000000000bb", "theirs"), 100)
        .await
        .unwrap()
        .id;
    assert_eq!(theirs, 1);
    h.store
        .transition(
            theirs,
            ProposalState::Pending,
            ProposalState::Denied,
            Settle {
                decided_by: Some("owner".into()),
                deny_reason: Some("not yours".into()),
                ..Settle::default()
            },
        )
        .await
        .unwrap();
    for (n, why) in [(2, "first"), (3, "second")] {
        let id = h.store.create(make(why), 100).await.unwrap().id;
        assert_eq!(id, n);
        h.store
            .transition(
                id,
                ProposalState::Pending,
                ProposalState::Denied,
                Settle {
                    decided_by: Some("owner".into()),
                    deny_reason: Some(format!("no {why}")),
                    ..Settle::default()
                },
            )
            .await
            .unwrap();
    }
    let id = h.store.create(make("third"), 100).await.unwrap().id;
    let mut p = h.store.get(id).await.unwrap().unwrap();
    p.state = ProposalState::Done;
    p.decided_by = Some("owner".into());

    let before = jiff::Timestamp::now().as_second();
    h.notifier.notify(ProposalEvent::Finished, &p);
    wait_for(&h.srv, 1).await;

    let log = h.srv.log.lock().unwrap();
    let r = &log[0];
    assert_eq!(r.path, "/hooks/cb");
    assert_eq!(r.headers["content-type"], "application/json");
    let stamp = r.headers[TIMESTAMP_HEADER].to_str().unwrap();
    assert!(stamp.parse::<i64>().unwrap() >= before);
    let delivery = r.headers[DELIVERY_HEADER].to_str().unwrap();
    assert_eq!(delivery.len(), 32);
    assert!(delivery.bytes().all(|b| b.is_ascii_hexdigit()));
    let sig = r.headers[SIGNATURE_HEADER].to_str().unwrap();
    assert!(verify(KEY.as_bytes(), stamp, &r.body, sig), "{sig}");

    let body: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(body["id"], 4);
    assert_eq!(body["source"], "triage");
    assert_eq!(body["dedupe_key"], "web-oom");
    assert_eq!(body["grant_id"], "grt_00000000000000aa");
    assert_eq!(body["rationale"], "third");
    assert_eq!(body["outcome"], "done");
    assert_eq!(body["decided_by"], "owner");
    assert_eq!(body["steps"][0]["tool"], "homelab_compose");
    assert_eq!(body["steps"][0]["args"], json!({"service": "web"}));
    assert_eq!(body["steps"][0]["state"], "pending");
    assert_eq!(body["truncated"], false);
    let ids: Vec<i64> = body["history"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["id"].as_i64().unwrap())
        .collect();
    assert_eq!(
        ids,
        [3, 2],
        "earlier ones of this grant, newest first; the other grant's is not there"
    );
    assert_eq!(body["history"][0]["state"], "denied");
    assert_eq!(body["history"][0]["rationale"], "second");
    assert_eq!(body["history"][0]["deny_reason"], "no second");
    assert!(body["history"][0]["decided_at"].is_string());
    assert!(body.get("evidence").is_none(), "evidence is not sent");
}

#[tokio::test]
async fn only_denials_expiries_and_finishes_call_back() {
    let h = Harness::new(&[], None, Some(KEY)).await;
    let p = proposal(1, ProposalState::Pending);
    h.notifier.notify(ProposalEvent::Created, &p);
    h.notifier.notify(ProposalEvent::Approved, &p);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(h.srv.hits(), 0);
    h.notifier
        .notify(ProposalEvent::Denied, &proposal(1, ProposalState::Denied));
    wait_for(&h.srv, 1).await;
    assert_eq!(h.srv.json(0)["outcome"], "denied");
}

#[tokio::test]
async fn a_source_without_a_callback_is_not_called() {
    let h = Harness::new(&[], None, Some(KEY)).await;
    let mut p = proposal(1, ProposalState::Done);
    p.source = "other".into();
    h.inner().send_callback(&p).await;
    assert_eq!(h.srv.hits(), 0);
}

#[test]
fn a_large_body_is_cut_down_to_the_cap() {
    let mut p = proposal(1, ProposalState::Done);
    p.steps = (0..16)
        .map(|i| Step {
            idx: i,
            tool: "homelab_logs".into(),
            args: json!({"n": i}),
            resolved_target: json!({}),
            digest: "d".into(),
            state: StepState::Done,
            result: Some(json!({"out": "y".repeat(60 * 1024)})),
        })
        .collect();
    let raw = callback_payload(&p, &[]);
    assert!(raw.to_string().len() > MAX_CALLBACK_BODY);
    let body = encode(raw);
    assert!(body.len() <= MAX_CALLBACK_BODY, "{}", body.len());
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["truncated"], true);
    assert_eq!(v["steps"].as_array().unwrap().len(), 16);
    let r = &v["steps"][0]["result"];
    assert_eq!(r["truncated"], true);
    assert!(r["bytes"].as_u64().unwrap() > 60 * 1024);
    // A small body is left alone.
    let small = encode(callback_payload(&proposal(1, ProposalState::Done), &[]));
    assert_eq!(
        serde_json::from_slice::<Value>(&small).unwrap()["truncated"],
        false
    );
}

// ---------------------------------------------------------------------------
// Delivery
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_redirect_is_not_followed() {
    let h = Harness::new(&[], None, Some(KEY)).await;
    h.policy.replace(
        PolicyConfig::from_yaml(&format!(
            "proposals:\n  callback_allowlist:\n    - http://{}/hooks/\n  callbacks:\n    triage: http://{}/hooks/redir\n",
            h.addr, h.addr
        ))
        .unwrap(),
    );
    h.inner()
        .send_callback(&proposal(1, ProposalState::Done))
        .await;
    assert_eq!(
        h.srv.paths(),
        ["/hooks/redir"],
        "no second request, no retry"
    );
}

#[tokio::test]
async fn a_server_error_is_retried_then_given_up() {
    let h = Harness::new(&[500], None, Some(KEY)).await;
    let (logs, _guard) = capture_logs();
    h.inner()
        .send_callback(&proposal(1, ProposalState::Done))
        .await;
    assert_eq!(h.srv.hits(), 3, "three tries");
    {
        // Every try carries the one delivery id, and its own valid signature.
        let log = h.srv.log.lock().unwrap();
        let ids: std::collections::BTreeSet<_> = log
            .iter()
            .map(|r| r.headers[DELIVERY_HEADER].clone())
            .collect();
        assert_eq!(ids.len(), 1);
        for r in log.iter() {
            let stamp = r.headers[TIMESTAMP_HEADER].to_str().unwrap();
            let sig = r.headers[SIGNATURE_HEADER].to_str().unwrap();
            assert!(verify(KEY.as_bytes(), stamp, &r.body, sig));
        }
    }
    let text = logs.text();
    assert_eq!(text.matches("WARN").count(), 1, "one warning: {text}");
    assert!(
        text.contains("status 500") && text.contains("not delivered"),
        "{text}"
    );
}

#[tokio::test]
async fn a_passing_failure_is_retried_to_success_and_a_refusal_is_not() {
    let h = Harness::new(&[503, 429, 200], None, Some(KEY)).await;
    h.inner()
        .send_callback(&proposal(1, ProposalState::Done))
        .await;
    assert_eq!(h.srv.hits(), 3);

    let h = Harness::new(&[400], None, Some(KEY)).await;
    h.inner()
        .send_callback(&proposal(1, ProposalState::Done))
        .await;
    assert_eq!(h.srv.hits(), 1, "a 4xx is final");
}

#[tokio::test]
async fn a_dead_target_is_retried_and_reported_without_its_address() {
    let (logs, _guard) = capture_logs();
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let h = Harness::new(&[], None, None).await;
    let n = ProposalNotifier::new(
        h.policy.clone(),
        h.store.clone(),
        Some(format!("http://{closed}/hookshot/very-secret-token")),
        None,
    )
    .unwrap()
    .with_retry(2, Duration::from_millis(5));
    n.inner
        .send_matrix(ProposalEvent::Created, &proposal(1, ProposalState::Pending))
        .await;
    let text = logs.text();
    assert!(
        text.contains("not delivered") && text.contains("connect"),
        "{text}"
    );
    assert!(
        !text.contains("very-secret-token") && !text.contains(&closed.to_string()),
        "{text}"
    );
}

#[tokio::test]
async fn logs_never_carry_the_url_or_the_key() {
    let h = Harness::new(&[500], Some("/hookshot/MATRIX-SECRET-PATH"), Some(KEY)).await;
    let (logs, _guard) = capture_logs();
    let p = proposal(1, ProposalState::Done);
    h.inner().send_matrix(ProposalEvent::Finished, &p).await;
    h.inner().send_callback(&p).await;
    let text = logs.text();
    assert!(text.contains("not delivered"), "{text}");
    for secret in [
        "MATRIX-SECRET-PATH",
        KEY,
        &h.addr.to_string(),
        "/hooks/cb",
        "sha256=",
    ] {
        assert!(!text.contains(secret), "{secret} in {text}");
    }
}

#[tokio::test]
async fn notify_returns_at_once_while_the_target_hangs() {
    let h = Harness::new(&[], Some("/hang"), Some(KEY)).await;
    h.policy.replace(
        PolicyConfig::from_yaml(&format!(
            "proposals:\n  callback_allowlist:\n    - http://{}/hooks/\n  callbacks:\n    triage: http://{}/hooks/hang\n",
            h.addr, h.addr
        ))
        .unwrap(),
    );
    let p = proposal(1, ProposalState::Done);
    let start = Instant::now();
    for _ in 0..20 {
        h.notifier.notify(ProposalEvent::Finished, &p);
    }
    assert!(
        start.elapsed() < Duration::from_millis(250),
        "{:?}",
        start.elapsed()
    );
    // The sends did start, and the caller is free meanwhile.
    wait_for(&h.srv, 2).await;
}

#[test]
fn notify_outside_a_runtime_is_a_no_op() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let h = rt.block_on(Harness::new(&[], Some("/m"), Some(KEY)));
    h.notifier
        .notify(ProposalEvent::Finished, &proposal(1, ProposalState::Done));
    drop(h);
}

// ---------------------------------------------------------------------------
// The policy is judged again at send time
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_policy_change_stops_a_callback_before_it_is_sent() {
    let h = Harness::new(&[], None, Some(KEY)).await;
    let p = proposal(1, ProposalState::Done);
    h.inner().send_callback(&p).await;
    assert_eq!(h.srv.hits(), 1);

    // The allowlist narrows to another host: the configured URL no longer
    // passes (the reload tests apply `checked`; here the policy in force
    // is built without it, as a defect or a race would leave it).
    let mut section = PolicyConfig::from_yaml(&policy_yaml(h.addr))
        .unwrap()
        .proposals()
        .unwrap()
        .clone();
    section.callback_allowlist = vec!["https://elsewhere.example/hooks/".into()];
    h.policy
        .replace(PolicyConfig::defaults().with_proposals_unchecked(section));
    let (logs, _guard) = capture_logs();
    h.inner().send_callback(&p).await;
    assert_eq!(h.srv.hits(), 1, "nothing sent");
    assert!(logs.text().contains("not allowed"), "{}", logs.text());

    // Proposals turned off stops the Matrix post too.
    let h = Harness::new(&[], Some("/m"), Some(KEY)).await;
    h.policy
        .replace(PolicyConfig::from_yaml("proposals:\n  enabled: false\n").unwrap());
    h.inner()
        .send_matrix(ProposalEvent::Finished, &proposal(1, ProposalState::Done))
        .await;
    h.inner()
        .send_callback(&proposal(1, ProposalState::Done))
        .await;
    assert_eq!(h.srv.hits(), 0);
}
