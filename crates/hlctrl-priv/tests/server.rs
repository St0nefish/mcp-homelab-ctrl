//! The connection loop, driven over `UnixStream::pair()`: the peer is this
//! test process, so `SO_PEERCRED` reports the test's own uid.

use std::any::Any;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use hlctrl_priv::proto::frame::limits;
use hlctrl_priv::proto::method::Method;
use hlctrl_priv::proto::ops::{
    Features, LockSessionParams, LockSessionResult, NoParams, Op, Platform, PolicySync,
    PolicySyncResult,
};
use hlctrl_priv::proto::stream::{
    STREAM_IN, STREAM_OUT, Sha256Hex, StreamIn, data_notifications, end_notification,
};
use hlctrl_priv::proto::version::BUILD_VERSION;
use hlctrl_priv::proto::{ErrorKind, HelperError, wire::Request};
use hlctrl_priv::server::{
    CallContext, Dispatcher, NoLog, PeerPolicy, PolicyLoadError, PolicySource, Server,
    SessionGuard, SessionOpener, StaticHost, StaticPolicy, peer_cred,
};
use proptest::prelude::*;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

fn own_uid() -> u32 {
    let (a, _b) = UnixStream::pair().unwrap();
    peer_cred(&a).unwrap().uid
}

fn policy_for(uid: u32) -> StaticPolicy {
    StaticPolicy {
        peer_uid: uid,
        digest: format!("sha256:{}", Sha256Hex::of(b"policy")),
    }
}

fn host() -> StaticHost {
    StaticHost {
        platform: Platform::Debian,
        features: Features {
            zfs: true,
            ..Features::default()
        },
    }
}

/// A test op with an input and an output stream: echoes stream 0 back on
/// stream 1 and returns its length.
struct Echo;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EchoParams {
    content: StreamIn,
}

impl Op for Echo {
    const METHOD: Method = Method::FileWrite;
    type Params = EchoParams;
    type Result = Value;
    fn input_stream(p: &EchoParams) -> Option<&StreamIn> {
        Some(&p.content)
    }
}

/// A test op that declares an input stream and fails without reading it.
struct Reject;

impl Op for Reject {
    const METHOD: Method = Method::FileAttrs;
    type Params = EchoParams;
    type Result = Value;
    fn input_stream(p: &EchoParams) -> Option<&StreamIn> {
        Some(&p.content)
    }
}

/// A test op whose result is over the 16 MiB response line limit.
struct Big;

impl Op for Big {
    const METHOD: Method = Method::DirList;
    type Params = NoParams;
    type Result = String;
}

/// A test op that reports whether it ran in a session.
struct InSession;

impl Op for InSession {
    const METHOD: Method = Method::PathStat;
    type Params = NoParams;
    type Result = Value;
}

struct Guard {
    calls: u32,
    dropped: Arc<AtomicBool>,
}

impl SessionGuard for Guard {
    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

struct Opener {
    dropped: Arc<AtomicBool>,
}

impl SessionOpener for Opener {
    fn open(
        &self,
        _ctx: &mut CallContext<'_>,
        params: LockSessionParams,
    ) -> Result<(LockSessionResult, Box<dyn SessionGuard>), HelperError> {
        Ok((
            LockSessionResult {
                held: params.keys,
                since: "2026-10-06T00:00:00Z".into(),
            },
            Box::new(Guard {
                calls: 0,
                dropped: self.dropped.clone(),
            }),
        ))
    }
}

fn dispatcher() -> Dispatcher {
    let mut d = Dispatcher::new();
    d.register::<Echo, _>(|ctx, p| {
        let bytes = ctx.read_input(&p.content)?;
        ctx.write_output(STREAM_OUT, &bytes)?;
        Ok(json!({"len": bytes.len()}))
    });
    d.register::<Reject, _>(|_ctx, _p| Err(HelperError::new(ErrorKind::Denied, "no")));
    d.register::<Big, _>(|_ctx, NoParams {}| Ok("x".repeat(limits::RESPONSE_LINE + 1)));
    d.register::<InSession, _>(|ctx, NoParams {}| {
        let calls = ctx
            .session()
            .and_then(|s| s.as_any_mut().downcast_mut::<Guard>())
            .map(|g| {
                g.calls += 1;
                g.calls
            });
        Ok(json!({"session_calls": calls}))
    });
    d
}

fn server_with(policy: impl PolicySource + 'static) -> Server {
    Server::new(Box::new(policy), Box::new(host()), dispatcher()).with_log(Box::new(NoLog))
}

fn server() -> Server {
    server_with(policy_for(own_uid()))
}

fn session_server(dropped: Arc<AtomicBool>) -> Server {
    server().with_sessions(Box::new(Opener { dropped }))
}

/// Run `server` on one end of a pair; returns the client end.
fn spawn(server: Server) -> (UnixStream, thread::JoinHandle<()>) {
    let (client, srv) = UnixStream::pair().unwrap();
    let handle = thread::spawn(move || {
        let write = srv.try_clone().unwrap();
        server.serve(srv, write);
    });
    (client, handle)
}

/// Send `input`, close the write half, and collect every line the server
/// sent until it closed. Asserts the server thread did not panic.
fn exchange(server: Server, input: &[u8]) -> Vec<Value> {
    let (mut client, handle) = spawn(server);
    // The server may close before reading everything; that is not an error
    // here.
    let _ = client.write_all(input);
    let _ = client.shutdown(std::net::Shutdown::Write);
    let mut out = Vec::new();
    let _ = client.read_to_end(&mut out);
    handle.join().expect("server thread panicked");
    parse_lines(&out)
}

fn parse_lines(out: &[u8]) -> Vec<Value> {
    out.split(|b| *b == b'\n')
        .filter(|l| !l.is_empty())
        .map(|l| serde_json::from_slice(l).expect("server sent a non-JSON line"))
        .collect()
}

fn req(id: u64, method: &str, params: Value) -> Vec<u8> {
    Request {
        id,
        method: method.into(),
        params: params.as_object().cloned(),
    }
    .to_line()
}

fn kind(v: &Value) -> &str {
    v["error"]["data"]["kind"].as_str().unwrap_or("<none>")
}

fn hello_server_policy_uid() -> u32 {
    own_uid()
}

// ---------------------------------------------------------------------------
// Peer check and policy (§3.4, §5.4)
// ---------------------------------------------------------------------------

#[test]
fn own_uid_is_accepted() {
    let out = exchange(server(), &req(1, "meta.hello", json!({})));
    assert_eq!(out.len(), 1);
    assert_eq!(out[0]["id"], 1);
    assert!(out[0].get("result").is_some(), "{}", out[0]);
}

#[test]
fn other_uid_is_unauthorized_before_any_byte_is_read() {
    let me = own_uid();
    if me == 0 {
        // Root is always accepted; there is no other uid to be from here.
        return;
    }
    let out = exchange(server_with(policy_for(me + 1)), b"");
    assert_eq!(out.len(), 1);
    assert_eq!(out[0]["id"], Value::Null);
    assert_eq!(out[0]["error"]["code"], -32011);
    assert_eq!(kind(&out[0]), "unauthorized");
    assert_eq!(out[0]["error"]["data"]["uid"], me);
}

/// A refused peer that wrote its request first, and keeps its write half
/// open as the client does, still reads the refusal and then a clean end of
/// stream: the helper reads what was sent (bounded) instead of closing on
/// unread input, which would reset the connection and lose the error (§3.4).
#[test]
fn a_refused_peer_that_wrote_first_reads_the_refusal() {
    let me = own_uid();
    if me == 0 {
        return;
    }
    let (mut client, handle) = spawn(server_with(policy_for(me + 1)));
    client
        .write_all(&req(1, "meta.hello", json!({})))
        .expect("the request is sent");
    // Let the server refuse and close before anything is read.
    handle.join().expect("server thread panicked");
    let mut out = Vec::new();
    client
        .read_to_end(&mut out)
        .expect("the refusal arrives, not a reset");
    let out = parse_lines(&out);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0]["id"], Value::Null);
    assert_eq!(kind(&out[0]), "unauthorized");
    assert_eq!(out[0]["error"]["data"]["uid"], me);
}

struct FailingPolicy;

impl PolicySource for FailingPolicy {
    fn load(&self) -> Result<Box<dyn PeerPolicy>, PolicyLoadError> {
        Err(PolicyLoadError::NotImplemented)
    }
}

#[test]
fn a_policy_failure_refuses_to_serve_without_revealing_it() {
    let out = exchange(server_with(FailingPolicy), &req(1, "meta.hello", json!({})));
    assert_eq!(out.len(), 1);
    assert_eq!(out[0]["id"], Value::Null);
    if own_uid() == 0 {
        assert_eq!(out[0]["error"]["code"], -32603);
        assert_eq!(out[0]["error"]["data"]["reason"], "policy");
    } else {
        // A non-root peer learns nothing about the policy's state.
        assert_eq!(kind(&out[0]), "unauthorized");
        assert!(out[0]["error"]["data"].get("reason").is_none());
    }
}

/// The recovery set: `policy.sync` answering a fixed digest.
fn recovery_dispatcher() -> Dispatcher {
    let mut d = Dispatcher::new();
    d.register::<PolicySync, _>(|_ctx, NoParams {}| {
        Ok(PolicySyncResult {
            digest: "sha256:synced".into(),
        })
    });
    d
}

fn recovering_server(peer_uid: Option<u32>) -> Server {
    server_with(FailingPolicy)
        .with_sessions(Box::new(Opener {
            dropped: Arc::new(AtomicBool::new(false)),
        }))
        .with_recovery(recovery_dispatcher(), peer_uid)
}

#[test]
fn a_policy_failure_serves_the_recovery_ops_to_the_recovery_peer() {
    let me = own_uid();
    let out = exchange(
        recovering_server(Some(me)),
        &req(1, "meta.hello", json!({})),
    );
    let r = &out[0]["result"];
    assert_eq!(r["ops"], json!(["meta.hello", "policy.sync"]), "{}", out[0]);
    assert_eq!(r["policy_digest"], "");
    assert_eq!(r["peer_uid"], me);

    let out = exchange(
        recovering_server(Some(me)),
        &req(2, "policy.sync", json!({})),
    );
    assert_eq!(out[0]["result"]["digest"], "sha256:synced", "{}", out[0]);

    // Nothing but the recovery set: not the server's ops, not a session.
    for method in ["file.write", "path.stat", "lock.session"] {
        let out = exchange(recovering_server(Some(me)), &req(3, method, json!({})));
        assert_eq!(
            kind(&out[0]),
            "unsupported_operation",
            "{method}: {}",
            out[0]
        );
    }
}

#[test]
fn a_policy_failure_refuses_any_other_peer_even_with_recovery() {
    let me = own_uid();
    if me == 0 {
        // Root is always served.
        return;
    }
    for peer_uid in [None, Some(me + 1)] {
        let out = exchange(
            recovering_server(peer_uid),
            &req(1, "policy.sync", json!({})),
        );
        assert_eq!(out.len(), 1);
        assert_eq!(kind(&out[0]), "unauthorized", "{peer_uid:?}");
        assert!(out[0]["error"]["data"].get("reason").is_none());
    }
}

#[test]
fn a_loaded_policy_ignores_the_recovery_set() {
    let me = own_uid();
    let server = server()
        .with_sessions(Box::new(Opener {
            dropped: Arc::new(AtomicBool::new(false)),
        }))
        .with_recovery(recovery_dispatcher(), Some(me));
    assert_eq!(
        server.recovery_ops(),
        Some(vec![Method::MetaHello, Method::PolicySync])
    );
    let out = exchange(server, &req(1, "policy.sync", json!({})));
    assert_eq!(kind(&out[0]), "unsupported_operation", "{}", out[0]);
    // And a loaded policy's peer check still applies with recovery set.
    if me != 0 {
        let out = exchange(
            server_with(policy_for(me + 1)).with_recovery(recovery_dispatcher(), Some(me)),
            &req(1, "policy.sync", json!({})),
        );
        assert_eq!(kind(&out[0]), "unauthorized", "{}", out[0]);
    }
}

/// Root is always accepted, whatever the policy's `peer_uid` (§3.4). Run as
/// root: `cargo test -p hlctrl-priv --test server -- --ignored root`.
#[test]
#[ignore = "needs root"]
fn root_peer_is_accepted_root_only() {
    assert_eq!(own_uid(), 0, "run this test as root");
    let out = exchange(
        server_with(policy_for(4242)),
        &req(1, "meta.hello", json!({})),
    );
    assert!(out[0].get("result").is_some(), "{}", out[0]);
}

// ---------------------------------------------------------------------------
// meta.hello (§4.6)
// ---------------------------------------------------------------------------

#[test]
fn hello_reports_everything() {
    let out = exchange(server(), &req(1, "meta.hello", json!({})));
    let r = &out[0]["result"];
    assert_eq!(
        r["protocol"],
        json!({"min": hlctrl_priv::proto::version::PROTOCOL, "max": hlctrl_priv::proto::version::PROTOCOL})
    );
    assert_eq!(r["helper_version"], BUILD_VERSION);
    assert_eq!(r["platform"], "debian");
    assert_eq!(r["features"]["zfs"], true);
    assert_eq!(r["peer_uid"], hello_server_policy_uid());
    assert!(r["policy_digest"].as_str().unwrap().starts_with("sha256:"));
    let ops: Vec<&str> = r["ops"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(ops.contains(&"meta.hello"));
    assert!(ops.contains(&"file.write"));
    assert!(!ops.contains(&"lock.session"), "no opener, no sessions");
    assert!(!ops.contains(&"zfs.pools"));
    // One digest pair per served op, this build's own.
    let digests = r["op_digests"].as_object().unwrap();
    let mut served: Vec<&str> = digests.keys().map(String::as_str).collect();
    served.sort_unstable();
    let mut listed = ops.clone();
    listed.sort_unstable();
    assert_eq!(served, listed);
    let own = hlctrl_priv::proto::digest::op_digest(hlctrl_priv::proto::Method::FileWrite).unwrap();
    assert_eq!(digests["file.write"]["params"], own.params.as_str());
    assert_eq!(digests["file.write"]["result"], own.result.as_str());
}

#[test]
fn hello_without_params_member_works_and_extra_params_are_schema() {
    let line = br#"{"jsonrpc":"2.0","id":4,"method":"meta.hello"}
"#;
    let out = exchange(server(), line);
    assert!(out[0].get("result").is_some());

    let out = exchange(server(), &req(5, "meta.hello", json!({"x": 1})));
    assert_eq!(out[0]["id"], 5);
    assert_eq!(kind(&out[0]), "schema");
}

// ---------------------------------------------------------------------------
// Framing (§4.1, §4.4)
// ---------------------------------------------------------------------------

#[test]
fn oversize_request_line_is_parse_error() {
    let mut line = vec![b' '; limits::REQUEST_LINE + 1];
    line.push(b'\n');
    let out = exchange(server(), &line);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0]["error"]["code"], -32700);
    assert_eq!(kind(&out[0]), "parse_error");
}

#[test]
fn request_at_the_limit_is_read() {
    // Pad the params object with a long string so the line is exactly the
    // limit; the request is then refused by schema, not by framing.
    let base = req(1, "meta.hello", json!({"pad": ""}));
    let pad = limits::REQUEST_LINE - (base.len() - 1);
    let line = req(1, "meta.hello", json!({"pad": "x".repeat(pad)}));
    assert_eq!(line.len() - 1, limits::REQUEST_LINE);
    let out = exchange(server(), &line);
    assert_eq!(kind(&out[0]), "schema");
}

#[test]
fn malformed_json_is_parse_error() {
    let out = exchange(server(), b"{\"jsonrpc\":\n");
    assert_eq!(kind(&out[0]), "parse_error");
    assert_eq!(out[0]["id"], Value::Null);
}

#[test]
fn truncated_line_is_parse_error() {
    let out = exchange(
        server(),
        br#"{"jsonrpc":"2.0","id":1,"method":"meta.hello"}"#,
    );
    assert_eq!(kind(&out[0]), "parse_error");
}

#[test]
fn wrong_jsonrpc_version_is_invalid_request() {
    let out = exchange(
        server(),
        b"{\"jsonrpc\":\"1.0\",\"id\":2,\"method\":\"meta.hello\"}\n",
    );
    assert_eq!(out[0]["id"], 2);
    assert_eq!(out[0]["error"]["code"], -32600);
}

#[test]
fn batch_is_refused() {
    let out = exchange(
        server(),
        b"[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"meta.hello\"}]\n",
    );
    assert_eq!(out.len(), 1);
    assert_eq!(out[0]["error"]["code"], -32600);
}

#[test]
fn notification_first_is_invalid_request() {
    let out = exchange(server(), &end_notification(1, STREAM_IN).to_line());
    assert_eq!(kind(&out[0]), "invalid_request");
}

#[test]
fn unknown_method_is_unsupported_with_op() {
    let out = exchange(server(), &req(3, "no.such_op", json!({})));
    assert_eq!(out[0]["id"], 3);
    assert_eq!(out[0]["error"]["code"], -32601);
    assert_eq!(out[0]["error"]["data"]["op"], "no.such_op");
}

#[test]
fn unimplemented_catalogue_method_is_unsupported() {
    let out = exchange(server(), &req(3, "zfs.pools", json!({})));
    assert_eq!(kind(&out[0]), "unsupported_operation");
    assert_eq!(out[0]["error"]["data"]["op"], "zfs.pools");
}

#[test]
fn second_request_outside_a_session_is_invalid_request() {
    let mut input = req(1, "meta.hello", json!({}));
    input.extend(req(2, "meta.hello", json!({})));
    let out = exchange(server(), &input);
    assert_eq!(out.len(), 2);
    assert_eq!(out[0]["id"], 1);
    assert!(out[0].get("result").is_some());
    assert_eq!(out[1]["id"], 2);
    assert_eq!(out[1]["error"]["code"], -32600);
}

#[test]
fn peer_closing_at_once_is_handled() {
    assert!(exchange(server(), b"").is_empty());
}

// ---------------------------------------------------------------------------
// Streams (§4.3)
// ---------------------------------------------------------------------------

fn echo_input(id: u64, payload: &[u8], declared: &StreamIn) -> Vec<u8> {
    let mut input = req(id, "file.write", json!({"content": declared}));
    for n in data_notifications(id, STREAM_IN, payload) {
        input.extend(n.to_line());
    }
    input.extend(end_notification(id, STREAM_IN).to_line());
    input
}

fn decode_out(lines: &[Value]) -> Vec<u8> {
    use base64::Engine as _;
    lines
        .iter()
        .filter(|l| l["method"] == "stream.data")
        .flat_map(|l| {
            assert_eq!(l["params"]["stream"], STREAM_OUT);
            base64::engine::general_purpose::STANDARD
                .decode(l["params"]["data"].as_str().unwrap())
                .unwrap()
        })
        .collect()
}

#[test]
fn stream_round_trip() {
    let payload: Vec<u8> = (0..200_000u32).map(|i| (i % 253) as u8).collect();
    let out = exchange(
        server(),
        &echo_input(7, &payload, &StreamIn::for_bytes(&payload)),
    );
    let last = out.last().unwrap();
    assert_eq!(last["id"], 7, "the final response comes last");
    assert_eq!(last["result"]["len"], payload.len());
    assert_eq!(decode_out(&out[..out.len() - 1]), payload);
}

#[test]
fn stream_digest_mismatch_is_invalid_input() {
    let mut decl = StreamIn::for_bytes(b"hello");
    decl.sha256 = Sha256Hex::of(b"other");
    let out = exchange(server(), &echo_input(1, b"hello", &decl));
    assert_eq!(out.len(), 1);
    assert_eq!(kind(&out[0]), "invalid_input");
}

#[test]
fn stream_length_mismatch_is_invalid_input() {
    let decl = StreamIn::for_bytes(b"hello world");
    let out = exchange(server(), &echo_input(1, b"hello", &decl));
    assert_eq!(kind(&out[0]), "invalid_input");
}

#[test]
fn stream_over_the_op_limit_is_limit_exceeded() {
    let big = vec![0u8; usize::try_from(limits::STREAM_IN_CONTENT).unwrap() + 1];
    let decl = StreamIn::for_bytes(&big);
    let out = exchange(server(), &req(1, "file.write", json!({ "content": decl })));
    assert_eq!(kind(&out[0]), "limit_exceeded");
}

#[test]
fn oversize_chunk_is_parse_error() {
    use base64::Engine as _;
    let chunk = vec![1u8; limits::STREAM_CHUNK + 1];
    let decl = StreamIn::for_bytes(&chunk);
    let mut input = req(1, "file.write", json!({ "content": decl }));
    let note = json!({"jsonrpc": "2.0", "method": "stream.data", "params": {
        "id": 1, "stream": 0,
        "data": base64::engine::general_purpose::STANDARD.encode(&chunk)}});
    input.extend(serde_json::to_vec(&note).unwrap());
    input.push(b'\n');
    let out = exchange(server(), &input);
    assert_eq!(kind(&out[0]), "parse_error");
}

#[test]
fn stream_for_another_call_is_invalid_request() {
    let payload = b"abc";
    let mut input = req(
        1,
        "file.write",
        json!({"content": StreamIn::for_bytes(payload)}),
    );
    for n in data_notifications(2, STREAM_IN, payload) {
        input.extend(n.to_line());
    }
    let out = exchange(server(), &input);
    assert_eq!(kind(&out[0]), "invalid_request");
}

// ---------------------------------------------------------------------------
// Sessions (§4.2)
// ---------------------------------------------------------------------------

fn lock_session(id: u64) -> Vec<u8> {
    req(
        id,
        "lock.session",
        json!({"keys": [{"kind": "project", "name": "app", "mode": "ex"}],
               "wait_ms": 0, "holder": {"tool": "cli", "op": "test"}}),
    )
}

/// Send one line and read exactly one response line.
fn roundtrip(client: &mut UnixStream, line: &[u8]) -> Value {
    client.write_all(line).unwrap();
    read_one(client)
}

fn read_one(client: &mut UnixStream) -> Value {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = client.read(&mut byte).unwrap();
        assert!(n > 0, "server closed before a full line");
        if byte[0] == b'\n' {
            return serde_json::from_slice(&buf).unwrap();
        }
        buf.push(byte[0]);
    }
}

#[test]
fn session_accepts_sequential_calls_and_ends_on_close() {
    let dropped = Arc::new(AtomicBool::new(false));
    let (mut client, handle) = spawn(session_server(dropped.clone()));

    let opened = roundtrip(&mut client, &lock_session(1));
    assert_eq!(opened["result"]["held"][0]["name"], "app");

    for (id, n) in [(2, 1), (3, 2), (4, 3)] {
        let r = roundtrip(&mut client, &req(id, "path.stat", json!({})));
        assert_eq!(r["id"], id);
        assert_eq!(r["result"]["session_calls"], n);
    }
    // An op error inside a session does not end it.
    let r = roundtrip(&mut client, &req(5, "zfs.pools", json!({})));
    assert_eq!(kind(&r), "unsupported_operation");
    let r = roundtrip(&mut client, &req(6, "meta.hello", json!({})));
    assert!(
        r["result"]["ops"]
            .as_array()
            .unwrap()
            .contains(&json!("lock.session"))
    );

    drop(client);
    handle.join().unwrap();
    assert!(
        dropped.load(Ordering::SeqCst),
        "the session guard was dropped"
    );
}

#[test]
fn session_pipelining_is_refused() {
    let dropped = Arc::new(AtomicBool::new(false));
    let (mut client, handle) = spawn(session_server(dropped));
    roundtrip(&mut client, &lock_session(1));

    // Two requests before reading either response. The server may read
    // them in one read; give it no way to see them apart.
    let mut both = req(2, "path.stat", json!({}));
    both.extend(req(3, "path.stat", json!({})));
    client.write_all(&both).unwrap();
    let mut out = Vec::new();
    client.read_to_end(&mut out).unwrap();
    handle.join().unwrap();
    let lines = parse_lines(&out);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[0]["id"], 2);
    assert!(lines[0].get("result").is_some());
    assert_eq!(lines[1]["id"], 3);
    assert_eq!(lines[1]["error"]["code"], -32600);
}

#[test]
fn nested_lock_session_is_invalid_request_and_closes() {
    let dropped = Arc::new(AtomicBool::new(false));
    let (mut client, handle) = spawn(session_server(dropped));
    roundtrip(&mut client, &lock_session(1));
    let r = roundtrip(&mut client, &lock_session(2));
    assert_eq!(kind(&r), "invalid_request");
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).unwrap();
    assert!(rest.is_empty());
    handle.join().unwrap();
}

#[test]
fn session_idle_timeout_closes() {
    let dropped = Arc::new(AtomicBool::new(false));
    let srv = session_server(dropped.clone()).with_idle_timeout(Duration::from_millis(100));
    let (mut client, handle) = spawn(srv);
    roundtrip(&mut client, &lock_session(1));
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).unwrap();
    assert!(rest.is_empty(), "the helper closes without a message");
    handle.join().unwrap();
    assert!(dropped.load(Ordering::SeqCst));
}

#[test]
fn lock_session_without_an_opener_is_unsupported() {
    let out = exchange(server(), &lock_session(1));
    assert_eq!(kind(&out[0]), "unsupported_operation");
}

// ---------------------------------------------------------------------------
// Unread input streams, limits and out-of-turn lines (review fixes)
// ---------------------------------------------------------------------------

/// A request with a declared stream 0, followed by the stream itself.
fn with_stream(id: u64, method: &str, payload: &[u8]) -> Vec<u8> {
    let mut input = req(id, method, json!({"content": StreamIn::for_bytes(payload)}));
    for n in data_notifications(id, STREAM_IN, payload) {
        input.extend(n.to_line());
    }
    input.extend(end_notification(id, STREAM_IN).to_line());
    input
}

#[test]
fn unread_input_is_drained_outside_a_session() {
    let payload = vec![7u8; 200_000];
    let out = exchange(server(), &with_stream(1, "file.attrs", &payload));
    // Only the handler's answer: the drained stream is not read as a
    // second call.
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0]["id"], 1);
    assert_eq!(kind(&out[0]), "denied");
}

#[test]
fn unread_input_is_drained_in_a_session() {
    let (mut client, handle) = spawn(session_server(Arc::new(AtomicBool::new(false))));
    roundtrip(&mut client, &lock_session(1));
    let r = roundtrip(&mut client, &with_stream(2, "file.attrs", b"abcdef"));
    assert_eq!(r["id"], 2);
    assert_eq!(kind(&r), "denied");
    // An op this helper does not serve: its stream is drained too.
    let r = roundtrip(&mut client, &with_stream(3, "zfs.create", b"xyz"));
    assert_eq!(kind(&r), "unsupported_operation");
    let r = roundtrip(&mut client, &req(4, "path.stat", json!({})));
    assert_eq!(r["id"], 4);
    assert_eq!(
        r["result"]["session_calls"], 1,
        "the session is still in step"
    );
    drop(client);
    handle.join().unwrap();
}

#[test]
fn oversize_client_line_mid_stream_is_parse_error_and_closes() {
    let decl = StreamIn::for_bytes(b"abc");
    let mut input = req(1, "file.write", json!({ "content": decl }));
    input.extend(vec![b'x'; limits::CLIENT_LINE + 1]);
    input.push(b'\n');
    let out = exchange(server(), &input);
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(kind(&out[0]), "parse_error");
    assert_eq!(out[0]["error"]["data"]["limit"], limits::CLIENT_LINE);
}

#[test]
fn result_over_the_response_limit_is_limit_exceeded() {
    let out = exchange(server(), &req(1, "dir.list", json!({})));
    assert_eq!(out.len(), 1);
    assert_eq!(out[0]["id"], 1);
    assert_eq!(kind(&out[0]), "limit_exceeded");
    assert_eq!(out[0]["error"]["data"]["limit"], "response_line");
    assert_eq!(out[0]["error"]["data"]["max"], limits::RESPONSE_LINE);
}

#[test]
fn stream_for_another_id_ends_the_session() {
    let (mut client, handle) = spawn(session_server(Arc::new(AtomicBool::new(false))));
    roundtrip(&mut client, &lock_session(1));
    let payload = b"abc";
    let mut input = req(
        2,
        "file.write",
        json!({"content": StreamIn::for_bytes(payload)}),
    );
    for n in data_notifications(3, STREAM_IN, payload) {
        input.extend(n.to_line());
    }
    let r = roundtrip(&mut client, &input);
    assert_eq!(r["id"], 2);
    assert_eq!(kind(&r), "invalid_request");
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).unwrap();
    assert!(rest.is_empty(), "the session closed");
    handle.join().unwrap();
}

#[test]
fn empty_chunk_mid_stream_is_invalid_request() {
    let decl = StreamIn::for_bytes(b"abc");
    let mut input = req(1, "file.write", json!({ "content": decl }));
    input.extend(
        serde_json::to_vec(&json!({"jsonrpc": "2.0", "method": "stream.data",
                                   "params": {"id": 1, "stream": 0, "data": ""}}))
        .unwrap(),
    );
    input.push(b'\n');
    let out = exchange(server(), &input);
    assert_eq!(out.len(), 1);
    assert_eq!(kind(&out[0]), "invalid_request");
}

#[test]
fn a_stalled_request_line_is_closed_without_a_response() {
    // The idle wait is long; the started line must still finish within the
    // request deadline.
    let srv = server()
        .with_idle_timeout(Duration::from_secs(600))
        .with_request_deadline(Duration::from_millis(100));
    let (mut client, handle) = spawn(srv);
    client.write_all(br#"{"jsonrpc":"2.0","#).unwrap();
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).unwrap();
    assert!(rest.is_empty());
    handle.join().unwrap();
}

/// A request line dripped one byte at a time keeps the peer active, but the
/// deadline runs from the line's first byte, not from the last one.
#[test]
fn a_slow_drip_request_line_hits_the_deadline() {
    let srv = server()
        .with_idle_timeout(Duration::from_secs(600))
        .with_request_deadline(Duration::from_millis(200));
    let (mut client, handle) = spawn(srv);
    let mut reader = client.try_clone().unwrap();
    let started = std::time::Instant::now();
    let drip = thread::spawn(move || {
        let line = req(1, "meta.hello", json!({}));
        for byte in line {
            if client.write_all(&[byte]).is_err() {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
    });
    let mut rest = Vec::new();
    let _ = reader.read_to_end(&mut rest);
    let elapsed = started.elapsed();
    assert!(rest.is_empty(), "closed without a response");
    assert!(
        elapsed < Duration::from_millis(900),
        "closed by the deadline, not after the whole drip ({elapsed:?})"
    );
    handle.join().unwrap();
    drip.join().unwrap();
}

/// A declared stream longer than the op's limit cannot be drained safely:
/// the handler's answer is marked as the last message and the connection
/// closes, even inside a session.
#[test]
fn a_drain_over_the_bound_closes_the_session() {
    let (mut client, handle) = spawn(session_server(Arc::new(AtomicBool::new(false))));
    roundtrip(&mut client, &lock_session(1));
    let mut decl = StreamIn::for_bytes(b"x");
    decl.length = limits::STREAM_IN_CONTENT + 1;
    let r = roundtrip(
        &mut client,
        &req(2, "file.attrs", json!({ "content": decl })),
    );
    assert_eq!(r["id"], 2);
    assert_eq!(kind(&r), "denied");
    assert_eq!(r["error"]["data"]["connection"], "closed");
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).unwrap();
    assert!(rest.is_empty());
    handle.join().unwrap();
}

/// Errors the session survives carry no closing mark; ones it does not, do.
#[test]
fn closing_errors_are_marked_and_others_are_not() {
    let (mut client, handle) = spawn(session_server(Arc::new(AtomicBool::new(false))));
    roundtrip(&mut client, &lock_session(1));
    let r = roundtrip(&mut client, &with_stream(2, "file.attrs", b"abc"));
    assert_eq!(kind(&r), "denied");
    assert!(r["error"]["data"].get("connection").is_none(), "{r}");
    let mut decl = StreamIn::for_bytes(b"abc");
    decl.length = limits::STREAM_IN_CONTENT + 1;
    let r = roundtrip(
        &mut client,
        &req(3, "file.write", json!({ "content": decl })),
    );
    assert_eq!(kind(&r), "limit_exceeded");
    assert_eq!(r["error"]["data"]["connection"], "closed");
    drop(client);
    handle.join().unwrap();
}

#[test]
fn a_stalled_input_stream_is_closed() {
    let srv = server()
        .with_idle_timeout(Duration::from_secs(600))
        .with_request_deadline(Duration::from_millis(100));
    let (mut client, handle) = spawn(srv);
    // The declared stream never arrives.
    client
        .write_all(&req(
            1,
            "file.write",
            json!({"content": StreamIn::for_bytes(b"abc")}),
        ))
        .unwrap();
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).unwrap();
    assert!(parse_lines(&rest).is_empty(), "peer treated as gone");
    handle.join().unwrap();
}

#[test]
fn idle_wait_for_the_first_byte_closes() {
    let srv = server().with_idle_timeout(Duration::from_millis(100));
    let (mut client, handle) = spawn(srv);
    let mut rest = Vec::new();
    client.read_to_end(&mut rest).unwrap();
    assert!(rest.is_empty());
    handle.join().unwrap();
}

// ---------------------------------------------------------------------------
// Robustness: hostile input never panics, and is always answered with
// well-formed lines.
// ---------------------------------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    #[test]
    fn arbitrary_bytes_never_panic_the_server(input in proptest::collection::vec(any::<u8>(), 0..512)) {
        let out = exchange(server(), &input);
        prop_assert!(out.len() <= 2);
        for line in &out {
            prop_assert_eq!(&line["jsonrpc"], "2.0");
        }
    }

    #[test]
    fn arbitrary_json_requests_never_panic_the_server(
        id in any::<u64>(),
        method in prop_oneof![Just("meta.hello".to_string()), Just("file.write".to_string()),
                              Just("lock.session".to_string()), "[a-z.]{0,12}"],
        key in "[a-z]{1,6}",
        val in any::<i64>(),
    ) {
        let out = exchange(server(), &req(id, &method, json!({ key: val })));
        prop_assert_eq!(out.len(), 1);
        prop_assert_eq!(&out[0]["id"], &json!(id));
    }
}
