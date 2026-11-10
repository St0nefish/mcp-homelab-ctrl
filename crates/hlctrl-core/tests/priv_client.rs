//! `hlctrl_core::priv_client` against the real helper server loop, run
//! in-process over `UnixStream::pair()`: no SSH, no root. The peer is this
//! test process, so the helper sees the test's own uid.

use std::any::Any;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use hlctrl_core::HlError;
use hlctrl_core::priv_client::{
    ChannelEnd, ConnectFn, HelloInfo, HelperConn, PrivClient, PrivTransport, StreamBuffers,
};
use hlctrl_priv::proto::digest::{OpDigest, op_digests};
use hlctrl_priv::proto::frame::limits;
use hlctrl_priv::proto::method::Method;
use hlctrl_priv::proto::ops::{
    Features, Holder, HolderTool, LockKey, LockKind, LockMode, LockSessionParams,
    LockSessionResult, MetaHello, MetaPolicyGet, NoParams, Op, Platform,
};
use hlctrl_priv::proto::stream::{STREAM_ERR, STREAM_OUT, StreamIn};
use hlctrl_priv::proto::version::PROTOCOL;
use hlctrl_priv::proto::version::{BUILD_VERSION, PROTOCOL_RANGE, VersionSkew};
use hlctrl_priv::proto::{self, ErrorKind, HelperError};
use hlctrl_priv::server::{
    CallContext, Dispatcher, NoLog, Server, SessionGuard, SessionOpener, StaticHost, StaticPolicy,
    peer_cred,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

// ---------------------------------------------------------------------------
// Test ops and server
// ---------------------------------------------------------------------------

/// Echoes stream 0 to stream 1, and writes a fixed line to stream 2.
struct Echo;

#[derive(Serialize, Deserialize)]
struct EchoParams {
    content: StreamIn,
}

#[derive(Debug, Serialize, Deserialize)]
struct EchoResult {
    len: usize,
}

impl Op for Echo {
    const METHOD: Method = Method::FileWrite;
    type Params = EchoParams;
    type Result = EchoResult;
    fn input_stream(p: &EchoParams) -> Option<&StreamIn> {
        Some(&p.content)
    }
}

/// Declares an input stream and fails without reading it.
struct Reject;

impl Op for Reject {
    const METHOD: Method = Method::FileAttrs;
    type Params = EchoParams;
    type Result = Value;
    fn input_stream(p: &EchoParams) -> Option<&StreamIn> {
        Some(&p.content)
    }
}

/// Counts its calls within the session.
struct Count;

impl Op for Count {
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

struct Opener(Arc<AtomicBool>);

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
                dropped: self.0.clone(),
            }),
        ))
    }
}

fn own_uid() -> u32 {
    let (a, _b) = StdUnixStream::pair().unwrap();
    peer_cred(&a).unwrap().uid
}

fn make_server(
    peer_uid: u32,
    dropped: Arc<AtomicBool>,
    digests: Option<BTreeMap<String, OpDigest>>,
) -> Server {
    let mut d = Dispatcher::new();
    d.register::<Echo, _>(|ctx, p| {
        let bytes = ctx.read_input(&p.content)?;
        ctx.write_output(STREAM_OUT, &bytes)?;
        ctx.write_output(STREAM_ERR, b"done\n")?;
        Ok(EchoResult { len: bytes.len() })
    });
    d.register::<Reject, _>(|_ctx, _p| Err(HelperError::new(ErrorKind::Denied, "no")));
    d.register::<Count, _>(|ctx, NoParams {}| {
        let calls = ctx
            .session()
            .and_then(|s| s.as_any_mut().downcast_mut::<Guard>())
            .map(|g| {
                g.calls += 1;
                g.calls
            });
        Ok(json!({ "calls": calls }))
    });
    let server = Server::new(
        Box::new(StaticPolicy {
            peer_uid,
            digest: "sha256:abc".into(),
        }),
        Box::new(StaticHost {
            platform: Platform::Debian,
            features: Features::default(),
        }),
        d,
    )
    .with_sessions(Box::new(Opener(dropped)))
    .with_log(Box::new(NoLog));
    match digests {
        Some(d) => server.with_op_digests(d),
        None => server,
    }
}

fn tokio_stream(c: StdUnixStream) -> std::io::Result<tokio::net::UnixStream> {
    c.set_nonblocking(true)?;
    tokio::net::UnixStream::from_std(c)
}

struct InProcess {
    transport: Arc<dyn PrivTransport>,
    conns: Arc<AtomicUsize>,
    dropped: Arc<AtomicBool>,
}

impl InProcess {
    fn client(&self) -> PrivClient {
        PrivClient::new("node1", self.transport.clone())
    }
}

/// A transport whose every connection is served by a fresh in-process
/// server. Clients built on the same transport share its hello cache, as
/// clients of one pooled session do.
fn in_process(peer_uid: u32) -> InProcess {
    in_process_with(peer_uid, None)
}

/// As [`in_process`], with the helper's `meta.hello` reporting `digests` as
/// its `op_digests` (`None`: this build's own).
fn in_process_with(peer_uid: u32, digests: Option<BTreeMap<String, OpDigest>>) -> InProcess {
    let conns = Arc::new(AtomicUsize::new(0));
    let dropped = Arc::new(AtomicBool::new(false));
    let (c2, d2) = (conns.clone(), dropped.clone());
    let transport: Arc<dyn PrivTransport> = Arc::new(ConnectFn::new(move || {
        c2.fetch_add(1, Ordering::SeqCst);
        let (client, srv) = StdUnixStream::pair()?;
        let server = make_server(peer_uid, d2.clone(), digests.clone());
        std::thread::spawn(move || {
            let write = srv.try_clone().unwrap();
            server.serve(srv, write);
        });
        tokio_stream(client)
    }));
    InProcess {
        transport,
        conns,
        dropped,
    }
}

/// A client talking to a scripted peer: `script` gets the server end of
/// every connection. The session's hello cache is filled with a hello of
/// this build, so the script sees only the calls the test makes.
fn scripted(script: impl Fn(StdUnixStream) + Send + Sync + Clone + 'static) -> PrivClient {
    let transport = scripted_transport(script);
    let cell = futures::FutureExt::now_or_never(transport.hello_cache())
        .expect("ConnectFn's cache is ready")
        .unwrap();
    cell.set(Arc::new(HelloInfo::new(own_hello())));
    PrivClient::new("node1", transport)
}

/// A client talking to a scripted peer that also answers `meta.hello`.
fn scripted_hello(script: impl Fn(StdUnixStream) + Send + Sync + Clone + 'static) -> PrivClient {
    PrivClient::new("node1", scripted_transport(script))
}

fn scripted_transport(
    script: impl Fn(StdUnixStream) + Send + Sync + Clone + 'static,
) -> Arc<dyn PrivTransport> {
    Arc::new(ConnectFn::new(move || {
        let (client, srv) = StdUnixStream::pair()?;
        let script = script.clone();
        std::thread::spawn(move || script(srv));
        tokio_stream(client)
    }))
}

/// The hello a helper of this very build serving the whole catalogue gives.
fn own_hello() -> hlctrl_priv::proto::ops::HelloResult {
    hlctrl_priv::proto::ops::HelloResult {
        protocol: PROTOCOL_RANGE,
        helper_version: BUILD_VERSION.into(),
        platform: Platform::Debian,
        ops: Method::ALL.iter().map(|m| m.as_str().to_string()).collect(),
        features: Features::default(),
        policy_digest: "sha256:00".into(),
        peer_uid: 991,
        op_digests: op_digests().clone(),
    }
}

fn read_request_line(s: &mut StdUnixStream) -> Value {
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    while s.read(&mut b).unwrap_or(0) == 1 && b[0] != b'\n' {
        line.push(b[0]);
    }
    serde_json::from_slice(&line).unwrap_or(Value::Null)
}

fn send_json(s: &mut StdUnixStream, v: &Value) {
    let mut line = serde_json::to_vec(v).unwrap();
    line.push(b'\n');
    let _ = s.write_all(&line);
}

fn helper_kind(e: &HlError) -> Option<ErrorKind> {
    match e {
        HlError::Helper { error, .. } => Some(error.kind),
        _ => None,
    }
}

fn key() -> LockKey {
    LockKey {
        kind: LockKind::Project,
        name: "app".into(),
        mode: LockMode::Ex,
    }
}

fn holder() -> Holder {
    Holder {
        tool: HolderTool::Cli,
        op: "test".into(),
        reason: None,
    }
}

// ---------------------------------------------------------------------------
// hello and versioning (§4.6)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn hello_round_trips_and_is_cached_per_session() {
    let ip = in_process(own_uid());
    let info = ip.client().hello().await.unwrap();
    assert_eq!(info.hello.helper_version, BUILD_VERSION);
    assert_eq!(info.hello.peer_uid, own_uid());
    assert!(info.hello.has_op(Method::LockSession));
    assert!(info.hello.has_op(Method::FileWrite));
    // Same protocol. (This in-process helper serves only a few ops, so the
    // rest of the catalogue is reported missing.)
    assert!(
        !info
            .skew
            .iter()
            .any(|s| matches!(s, VersionSkew::Protocol { .. })),
        "{:?}",
        info.skew
    );
    // A second client of the same pooled session reuses the cache.
    ip.client().hello().await.unwrap();
    assert_eq!(ip.conns.load(Ordering::SeqCst), 1, "hello is fetched once");
}

#[tokio::test]
async fn version_skew_warns_and_proceeds() {
    let client = scripted_hello(|mut s| {
        let req = read_request_line(&mut s);
        send_json(
            &mut s,
            &json!({"jsonrpc": "2.0", "id": req["id"], "result": {
            "protocol": {"min": PROTOCOL + 1, "max": PROTOCOL + 2}, "helper_version": "99.0.0",
            "platform": "nixos", "ops": ["meta.hello", "some.future_op"],
            "features": {"zfs": false, "btrfs": true, "docker": false, "nfsd_unlock": false},
            "policy_digest": "sha256:00", "peer_uid": 991}}),
        );
    });
    let info = client.hello().await.expect("skew never refuses");
    assert_eq!(info.hello.platform, Platform::Nixos);
    // The protocol is out of range, every catalogue op but `meta.hello` is
    // missing and there are no digests; the build difference (99.0.0) is not
    // itself a skew.
    assert_eq!(info.skew.len(), 3, "{:?}", info.skew);
    assert_eq!(info.skew[2], VersionSkew::NoDigests);
    assert!(matches!(
        info.skew[0],
        VersionSkew::Protocol {
            client: PROTOCOL,
            ..
        }
    ));
    match &info.skew[1] {
        VersionSkew::MissingOps { ops } => {
            assert!(ops.contains(&Method::DockerPs), "{ops:?}");
            assert!(!ops.contains(&Method::MetaHello), "{ops:?}");
        }
        other => panic!("expected MissingOps; got {other:?}"),
    }
}

/// The same protocol, every op and the same schemas from a different build:
/// no skew at all.
#[tokio::test]
async fn a_build_difference_alone_is_not_skew() {
    let ops: Vec<&str> = Method::ALL.iter().map(|m| m.as_str()).collect();
    let digests = serde_json::to_value(op_digests()).unwrap();
    let client = scripted_hello(move |mut s| {
        let req = read_request_line(&mut s);
        send_json(
            &mut s,
            &json!({"jsonrpc": "2.0", "id": req["id"], "result": {
            "protocol": {"min": PROTOCOL, "max": PROTOCOL}, "helper_version": "99.0.0",
            "platform": "debian", "ops": ops,
            "features": {"zfs": true, "btrfs": false, "docker": true, "nfsd_unlock": false},
            "policy_digest": "sha256:00", "peer_uid": 991, "op_digests": digests}}),
        );
    });
    let info = client.hello().await.expect("hello");
    assert_eq!(info.hello.helper_version, "99.0.0");
    assert!(info.skew.is_empty(), "{:?}", info.skew);
}

#[tokio::test]
async fn an_op_missing_from_hello_is_still_called_and_fails_typed() {
    let client = in_process(own_uid()).client();
    assert!(
        !client
            .hello()
            .await
            .unwrap()
            .hello
            .has_op(Method::MetaPolicyGet)
    );
    let err = client
        .call::<MetaPolicyGet>(&NoParams {})
        .await
        .unwrap_err();
    assert!(
        matches!(&err, HlError::UnsupportedOperation { node, op } if node == "node1" && op == "meta.policy_get"),
        "{err:?}"
    );
}

// ---------------------------------------------------------------------------
// Calls, streams and errors
// ---------------------------------------------------------------------------

#[tokio::test]
async fn streaming_call_round_trips() {
    let client = in_process(own_uid()).client();
    let payload: Vec<u8> = (0..300_000u32).map(|i| (i % 241) as u8).collect();
    let params = EchoParams {
        content: StreamIn::for_bytes(&payload),
    };
    let mut input: &[u8] = &payload;
    let mut sink = StreamBuffers::default();
    let r = client
        .call_streaming::<Echo>(&params, Some(&mut input), &mut sink)
        .await
        .unwrap();
    assert_eq!(r.len, payload.len());
    assert_eq!(sink.out, payload);
    assert_eq!(sink.err, b"done\n");
}

#[tokio::test]
async fn input_that_differs_from_its_declaration_is_invalid_input() {
    let client = in_process(own_uid()).client();
    let params = EchoParams {
        content: StreamIn::for_bytes(b"declared"),
    };
    let mut input: &[u8] = b"actually";
    let mut sink = StreamBuffers::default();
    let err = client
        .call_streaming::<Echo>(&params, Some(&mut input), &mut sink)
        .await
        .unwrap_err();
    assert!(matches!(err, HlError::InvalidInput { .. }), "{err:?}");
}

/// The helper refuses the declared length before reading a byte and closes;
/// the client's input write then fails, and the helper's answer still wins.
#[tokio::test]
async fn helper_error_before_reading_input_is_the_answer() {
    let client = in_process(own_uid()).client();
    let payload = vec![1u8; 2 * 1024 * 1024];
    let params = EchoParams {
        content: StreamIn::for_bytes(&payload),
    };
    let mut input: &[u8] = &payload;
    let mut sink = StreamBuffers::default();
    let err = client
        .call_streaming::<Echo>(&params, Some(&mut input), &mut sink)
        .await
        .unwrap_err();
    assert_eq!(helper_kind(&err), Some(ErrorKind::LimitExceeded), "{err:?}");
}

#[tokio::test]
async fn output_on_a_non_streaming_call_is_a_protocol_error() {
    let client = scripted(|mut s| {
        read_request_line(&mut s);
        let _ = s.write_all(
            b"{\"jsonrpc\":\"2.0\",\"method\":\"stream.data\",\"params\":{\"id\":1,\"stream\":1,\"data\":\"eA==\"}}\n\
              {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\n",
        );
    });
    let err = client.call::<MetaHello>(&NoParams {}).await.unwrap_err();
    assert_eq!(helper_kind(&err), Some(ErrorKind::Protocol), "{err:?}");
}

#[tokio::test]
async fn oversize_output_chunk_is_a_protocol_error() {
    use base64::Engine as _;
    let data =
        base64::engine::general_purpose::STANDARD.encode(vec![0u8; limits::STREAM_CHUNK + 1]);
    let client = scripted(move |mut s| {
        read_request_line(&mut s);
        send_json(
            &mut s,
            &json!({"jsonrpc": "2.0", "method": "stream.data",
                    "params": {"id": 1, "stream": 1, "data": data}}),
        );
    });
    let mut sink = StreamBuffers::default();
    let err = client
        .call_streaming::<MetaHello>(&NoParams {}, None, &mut sink)
        .await
        .unwrap_err();
    assert_eq!(helper_kind(&err), Some(ErrorKind::Protocol), "{err:?}");
}

#[tokio::test]
async fn unauthorized_peer_is_a_typed_helper_error() {
    let me = own_uid();
    if me == 0 {
        return;
    }
    let client = in_process(me + 1).client();
    let err = client.call::<MetaHello>(&NoParams {}).await.unwrap_err();
    assert_eq!(helper_kind(&err), Some(ErrorKind::Unauthorized), "{err:?}");
    if let HlError::Helper { error, .. } = &err {
        assert_eq!(error.data.get("uid"), Some(&json!(me)));
    }
}

/// The helper refuses an unauthorized peer before reading a byte and closes,
/// so the client's request write can race the close. The write failing must
/// never decide the outcome: the refusal is already readable.
#[tokio::test]
async fn unauthorized_is_deterministic_under_the_close_race() {
    let me = own_uid();
    if me == 0 {
        return;
    }
    let client = in_process(me + 1).client();
    for i in 0..200 {
        let err = client.call::<MetaHello>(&NoParams {}).await.unwrap_err();
        assert_eq!(
            helper_kind(&err),
            Some(ErrorKind::Unauthorized),
            "run {i}: {err:?}"
        );
    }
}

/// The other order: the request is already queued, unread, when the helper
/// refuses. The client reports the refusal, `unauthorized`, never the
/// close as `helper_unavailable`.
#[tokio::test]
async fn unauthorized_reaches_a_client_that_wrote_first() {
    let me = own_uid();
    if me == 0 {
        return;
    }
    let dropped = Arc::new(AtomicBool::new(false));
    let transport: Arc<dyn PrivTransport> = Arc::new(ConnectFn::new(move || {
        let (client, srv) = StdUnixStream::pair()?;
        let server = make_server(me + 1, dropped.clone(), None);
        std::thread::spawn(move || {
            // Serve only once the client's request is waiting unread.
            std::thread::sleep(std::time::Duration::from_millis(100));
            let write = srv.try_clone().unwrap();
            server.serve(srv, write);
        });
        tokio_stream(client)
    }));
    let client = PrivClient::new("node1", transport);
    let err = client.call::<MetaHello>(&NoParams {}).await.unwrap_err();
    assert_eq!(helper_kind(&err), Some(ErrorKind::Unauthorized), "{err:?}");
}

/// A client whose far end is gone before the request is written: the write
/// fails, so no request was sent.
fn peer_gone() -> PrivClient {
    let transport: Arc<dyn PrivTransport> = Arc::new(ConnectFn::new(|| {
        let (client, srv) = StdUnixStream::pair()?;
        drop(srv);
        tokio_stream(client)
    }));
    PrivClient::new("node1", transport)
}

#[tokio::test]
async fn closed_before_any_byte_is_helper_unavailable_not_unreachable() {
    let client = peer_gone();
    let err = client.call::<MetaHello>(&NoParams {}).await.unwrap_err();
    assert_eq!(
        helper_kind(&err),
        Some(ErrorKind::HelperUnavailable),
        "{err:?}"
    );
}

/// A connection that drops after the request went out — here mid-way
/// through the response — is a lost transport whose outcome is unknown:
/// the helper may have carried the call out.
#[tokio::test]
async fn closed_mid_response_is_unreachable_with_the_outcome_unknown() {
    let client = scripted(|mut s| {
        read_request_line(&mut s);
        let _ = s.write_all(br#"{"jsonrpc":"2.0","id":1,"res"#);
    });
    let err = client.call::<MetaHello>(&NoParams {}).await.unwrap_err();
    assert!(
        matches!(&err, HlError::Unreachable { node, outcome_unknown: true, .. } if node == "node1"),
        "{err:?}"
    );
}

/// A transport whose session is gone: a connection that closes before any
/// byte is a lost transport, not a missing helper.
struct LostSession(
    ConnectFn<Box<dyn Fn() -> std::io::Result<tokio::net::UnixStream> + Send + Sync>>,
);

#[async_trait::async_trait]
impl PrivTransport for LostSession {
    async fn connect(&self) -> Result<HelperConn, HlError> {
        self.0.connect().await
    }
    async fn hello_cache(&self) -> Result<Arc<hlctrl_core::priv_client::HelloCell>, HlError> {
        self.0.hello_cache().await
    }
    async fn policy_cache(&self) -> Result<Arc<hlctrl_core::priv_client::PolicyCell>, HlError> {
        self.0.policy_cache().await
    }
    async fn session_lost(&self) -> bool {
        true
    }
}

#[tokio::test]
async fn a_session_lost_before_any_byte_is_unreachable_not_helper_unavailable() {
    let connect: Box<dyn Fn() -> std::io::Result<tokio::net::UnixStream> + Send + Sync> =
        Box::new(|| {
            let (client, mut srv) = StdUnixStream::pair()?;
            std::thread::spawn(move || {
                read_request_line(&mut srv);
            });
            tokio_stream(client)
        });
    let client = PrivClient::new("node1", Arc::new(LostSession(ConnectFn::new(connect))));
    let err = client.call::<MetaHello>(&NoParams {}).await.unwrap_err();
    assert!(
        matches!(
            &err,
            HlError::Unreachable {
                outcome_unknown: true,
                ..
            }
        ),
        "{err:?}"
    );
}

/// The end of a scripted relay channel: the exit status it reports.
struct Exited(Option<i32>);

#[async_trait::async_trait]
impl ChannelEnd for Exited {
    async fn exit_code(&mut self) -> Option<i32> {
        self.0
    }
}

/// A relay channel over a session reported `lost` or up, whose far end
/// closes without a byte, either after reading the request (the helper died
/// mid-request) or before (the request write fails), and whose relay exited
/// with `exit`.
struct RelayExit {
    exit: Option<i32>,
    session_lost: bool,
    read_request: bool,
    caches: ConnectFn<Box<dyn Fn() -> std::io::Result<tokio::net::UnixStream> + Send + Sync>>,
}

#[async_trait::async_trait]
impl PrivTransport for RelayExit {
    async fn connect(&self) -> Result<HelperConn, HlError> {
        let (client, mut srv) = StdUnixStream::pair().map_err(HlError::Io)?;
        if self.read_request {
            std::thread::spawn(move || {
                read_request_line(&mut srv);
            });
        } else {
            drop(srv);
        }
        let conn = HelperConn::from(tokio_stream(client).map_err(HlError::Io)?);
        Ok(conn.with_end(Box::new(Exited(self.exit))))
    }
    async fn hello_cache(&self) -> Result<Arc<hlctrl_core::priv_client::HelloCell>, HlError> {
        self.caches.hello_cache().await
    }
    async fn policy_cache(&self) -> Result<Arc<hlctrl_core::priv_client::PolicyCell>, HlError> {
        self.caches.policy_cache().await
    }
    async fn session_lost(&self) -> bool {
        self.session_lost
    }
}

fn relay_exit(exit: Option<i32>, session_lost: bool, read_request: bool) -> PrivClient {
    let unused: Box<dyn Fn() -> std::io::Result<tokio::net::UnixStream> + Send + Sync> =
        Box::new(|| Err(std::io::Error::other("unused")));
    PrivClient::new(
        "node1",
        Arc::new(RelayExit {
            exit,
            session_lost,
            read_request,
            caches: ConnectFn::new(unused),
        }),
    )
}

fn is_outcome_unknown(err: &HlError) -> bool {
    matches!(
        err,
        HlError::Unreachable {
            outcome_unknown: true,
            ..
        }
    )
}

/// The relay's own word that it could not reach the helper socket (§3.2), or
/// the shell's that it found no relay, is `helper_unavailable` whatever the
/// session check or the request says.
#[tokio::test]
async fn the_relay_unavailable_exits_are_helper_unavailable() {
    for exit in [i32::from(proto::RELAY_EXIT_UNAVAILABLE), 127] {
        for (lost, read) in [(true, true), (false, true), (true, false), (false, false)] {
            let err = relay_exit(Some(exit), lost, read)
                .call::<MetaHello>(&NoParams {})
                .await
                .unwrap_err();
            assert_eq!(
                helper_kind(&err),
                Some(ErrorKind::HelperUnavailable),
                "exit {exit} lost {lost} read {read}: {err:?}"
            );
        }
    }
}

/// A helper that died after reading the request (OOM-killed mid-operation):
/// any other relay exit, or none, is a lost transport with the outcome
/// unknown, even though the session is still up.
#[tokio::test]
async fn a_helper_dying_after_the_request_is_unreachable_with_the_outcome_unknown() {
    for exit in [None, Some(0), Some(1), Some(137), Some(255)] {
        for lost in [true, false] {
            let err = relay_exit(exit, lost, true)
                .call::<MetaHello>(&NoParams {})
                .await
                .unwrap_err();
            assert!(
                is_outcome_unknown(&err),
                "exit {exit:?} lost {lost}: {err:?}"
            );
        }
    }
}

/// When the request never went out, an up session means the helper is not
/// there; a lost one is a lost transport, outcome known.
#[tokio::test]
async fn without_a_sent_request_the_session_decides() {
    let up = relay_exit(Some(1), false, false)
        .call::<MetaHello>(&NoParams {})
        .await
        .unwrap_err();
    assert_eq!(
        helper_kind(&up),
        Some(ErrorKind::HelperUnavailable),
        "{up:?}"
    );
    let lost = relay_exit(Some(1), true, false)
        .call::<MetaHello>(&NoParams {})
        .await
        .unwrap_err();
    assert!(
        matches!(
            &lost,
            HlError::Unreachable {
                outcome_unknown: false,
                ..
            }
        ),
        "{lost:?}"
    );
}

/// A frame the live connection delivered whole that is not JSON-RPC stays a
/// protocol failure.
#[tokio::test]
async fn an_invalid_frame_from_a_live_connection_is_a_protocol_error() {
    let client = scripted(|mut s| {
        read_request_line(&mut s);
        let _ = s.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"res\n");
        std::thread::sleep(Duration::from_millis(200));
    });
    let err = client.call::<MetaHello>(&NoParams {}).await.unwrap_err();
    assert!(
        matches!(
            helper_kind(&err),
            Some(ErrorKind::Protocol | ErrorKind::ParseError)
        ),
        "{err:?}"
    );
}

#[tokio::test]
async fn response_for_another_id_is_a_protocol_error() {
    let client = scripted(|mut s| {
        read_request_line(&mut s);
        let _ = s.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{}}\n");
    });
    let err = client.call::<MetaHello>(&NoParams {}).await.unwrap_err();
    assert_eq!(helper_kind(&err), Some(ErrorKind::Protocol), "{err:?}");
}

#[tokio::test]
async fn call_timeout_is_ssh_timeout_classified_unreachable() {
    let client = scripted(|mut s| {
        read_request_line(&mut s);
        std::thread::sleep(Duration::from_millis(500));
    })
    .with_call_timeout(Some(Duration::from_millis(50)));
    let err = client.call::<MetaHello>(&NoParams {}).await.unwrap_err();
    assert!(matches!(err, HlError::Unreachable { .. }), "{err:?}");
}

// ---------------------------------------------------------------------------
// Sessions (§4.2)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn session_reuses_one_connection_and_ends_on_drop() {
    let ip = in_process(own_uid());
    let client = ip.client();
    let mut session = client.session(vec![key()], 0, holder()).await.unwrap();
    assert_eq!(session.held().held, vec![key()]);
    for n in 1..=3 {
        let r = session.call::<Count>(&NoParams {}).await.unwrap();
        assert_eq!(r["calls"], n);
    }
    // A typed op error inside a session leaves it usable.
    let err = session
        .call::<MetaPolicyGet>(&NoParams {})
        .await
        .unwrap_err();
    assert!(matches!(err, HlError::UnsupportedOperation { .. }));
    // So does an op that fails without reading its input: the helper drains
    // the stream.
    let mut input: &[u8] = b"payload";
    let mut sink = StreamBuffers::default();
    let err = session
        .call_streaming::<Reject>(
            &EchoParams {
                content: StreamIn::for_bytes(b"payload"),
            },
            Some(&mut input),
            &mut sink,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, HlError::Denied { .. }), "{err:?}");
    let r = session.call::<Count>(&NoParams {}).await.unwrap();
    assert_eq!(r["calls"], 4);
    // One connection for the hello (once per pooled session), one for the
    // whole session.
    assert_eq!(ip.conns.load(Ordering::SeqCst), 2);

    drop(session);
    for _ in 0..100 {
        if ip.dropped.load(Ordering::SeqCst) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the helper did not end the session after the client dropped it");
}

async fn echo_in_session(
    session: &mut hlctrl_core::priv_client::PrivSession,
    declared: StreamIn,
    payload: &[u8],
) -> HlError {
    let mut input: &[u8] = payload;
    let mut sink = StreamBuffers::default();
    session
        .call_streaming::<Echo>(
            &EchoParams { content: declared },
            Some(&mut input),
            &mut sink,
        )
        .await
        .unwrap_err()
}

/// The helper closes after any input-stream error before `stream.end`
/// (here `limit_exceeded` and `schema`), and the session follows its mark.
#[tokio::test]
async fn a_session_is_broken_after_an_input_error_the_helper_closes_on() {
    let big = vec![1u8; 2 * 1024 * 1024];
    let mut wrong_stream = StreamIn::for_bytes(b"abc");
    wrong_stream.stream = 1;
    for (declared, payload, kind) in [
        (StreamIn::for_bytes(&big), &big[..], "limit_exceeded"),
        (wrong_stream, &b"abc"[..], "schema"),
    ] {
        let client = in_process(own_uid()).client();
        let mut session = client.session(vec![key()], 0, holder()).await.unwrap();
        let err = echo_in_session(&mut session, declared, payload).await;
        let got = match &err {
            HlError::Helper { error, .. } => error.kind.as_str().to_string(),
            HlError::Schema { .. } => "schema".to_string(),
            other => format!("{other:?}"),
        };
        assert_eq!(got, kind);
        let err = session.call::<Count>(&NoParams {}).await.unwrap_err();
        assert_eq!(
            helper_kind(&err),
            Some(ErrorKind::Protocol),
            "{kind}: the session is closed: {err:?}"
        );
    }
}

/// A completed stream whose digest mismatches is the one input error the
/// helper keeps the session open after.
#[tokio::test]
async fn a_session_survives_a_completed_stream_mismatch() {
    let client = in_process(own_uid()).client();
    let mut session = client.session(vec![key()], 0, holder()).await.unwrap();
    let err = echo_in_session(&mut session, StreamIn::for_bytes(b"declared"), b"actually").await;
    assert!(matches!(err, HlError::InvalidInput { .. }), "{err:?}");
    let r = session.call::<Count>(&NoParams {}).await.unwrap();
    assert_eq!(r["calls"], 1);
}

/// A source that fails on its first read.
struct FailingSource;

impl tokio::io::AsyncRead for FailingSource {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Err(std::io::Error::other("disk on fire")))
    }
}

#[tokio::test]
async fn a_local_input_read_error_fails_the_call_with_its_source() {
    let client = in_process(own_uid()).client();
    let mut input = FailingSource;
    let mut sink = StreamBuffers::default();
    let err = client
        .call_streaming::<Echo>(
            &EchoParams {
                content: StreamIn::for_bytes(b"abc"),
            },
            Some(&mut input),
            &mut sink,
        )
        .await
        .unwrap_err();
    match &err {
        HlError::InputStream { node, source } => {
            assert_eq!(node, "node1");
            assert_eq!(source.to_string(), "disk on fire");
        }
        other => panic!("expected InputStream, got {other:?}"),
    }
}

/// A scripted helper that opens a session, answers `answered` further calls,
/// then runs `last` for the next one.
fn scripted_session(
    answered: u64,
    last: impl Fn(&mut StdUnixStream, &Value) + Send + Sync + Clone + 'static,
) -> PrivClient {
    scripted(move |mut s| {
        let open = read_request_line(&mut s);
        send_json(
            &mut s,
            &json!({"jsonrpc": "2.0", "id": open["id"],
                    "result": {"held": [], "since": "t"}}),
        );
        for _ in 0..answered {
            let req = read_request_line(&mut s);
            send_json(
                &mut s,
                &json!({"jsonrpc": "2.0", "id": req["id"], "result": {"calls": 1}}),
            );
        }
        let req = read_request_line(&mut s);
        last(&mut s, &req);
    })
}

#[tokio::test]
async fn a_session_stays_broken_after_a_timed_out_call() {
    let client = scripted_session(0, |_s, _req| std::thread::sleep(Duration::from_millis(500)))
        .with_call_timeout(Some(Duration::from_millis(50)));
    let mut session = client.session(vec![key()], 0, holder()).await.unwrap();
    let err = session.call::<Count>(&NoParams {}).await.unwrap_err();
    assert!(matches!(err, HlError::Unreachable { .. }), "{err:?}");
    let err = session.call::<Count>(&NoParams {}).await.unwrap_err();
    assert_eq!(helper_kind(&err), Some(ErrorKind::Protocol), "{err:?}");
}

#[tokio::test]
async fn a_null_id_error_on_the_nth_call_breaks_the_session() {
    let client = scripted_session(2, |s, _req| {
        send_json(
            s,
            &json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32600,
                    "message": "out of turn", "data": {"kind": "invalid_request"}}}),
        );
    });
    let mut session = client.session(vec![key()], 0, holder()).await.unwrap();
    for _ in 0..2 {
        session.call::<Count>(&NoParams {}).await.unwrap();
    }
    let err = session.call::<Count>(&NoParams {}).await.unwrap_err();
    assert_eq!(
        helper_kind(&err),
        Some(ErrorKind::InvalidRequest),
        "{err:?}"
    );
    let err = session.call::<Count>(&NoParams {}).await.unwrap_err();
    assert_eq!(
        helper_kind(&err),
        Some(ErrorKind::Protocol),
        "the session is closed: {err:?}"
    );
}

// ---------------------------------------------------------------------------
// schema digests (§4.6)
// ---------------------------------------------------------------------------

/// This build's digests with `op`'s params digest replaced: a helper whose
/// `op` takes params this client does not send the same way.
fn digests_with_other_params(op: Method) -> BTreeMap<String, OpDigest> {
    let mut d = op_digests().clone();
    d.get_mut(op.as_str()).unwrap().params = "0".repeat(64);
    d
}

/// A differing params digest refuses that op, typed and before anything is
/// sent; an op whose digests match is unaffected, in or out of a session.
#[tokio::test]
async fn an_op_with_differing_params_is_refused_before_sending() {
    let ip = in_process_with(own_uid(), Some(digests_with_other_params(Method::PathStat)));
    let client = ip.client();
    let err = client.call::<Count>(&NoParams {}).await.unwrap_err();
    match &err {
        HlError::HelperSchemaMismatch {
            node,
            op,
            helper_version,
            client_version,
            params,
            result,
        } => {
            assert_eq!(node, "node1");
            assert_eq!(*op, Method::PathStat);
            assert_eq!(helper_version, BUILD_VERSION);
            assert_eq!(client_version, BUILD_VERSION);
            assert!(*params);
            assert!(!*result);
        }
        other => panic!("expected HelperSchemaMismatch, got {other:?}"),
    }
    assert_eq!(
        hlctrl_core::error::envelope(&err)["error"],
        "helper_schema_mismatch"
    );
    assert_eq!(
        ip.conns.load(Ordering::SeqCst),
        1,
        "only the hello connected; the refused call sent nothing"
    );
    let info = client.hello().await.unwrap();
    assert_eq!(
        info.refusal(Method::PathStat).map(|m| m.op),
        Some(Method::PathStat)
    );
    assert!(info.refusal(Method::FileWrite).is_none());

    // An op whose digests match still works.
    let mut input: &[u8] = b"hello";
    let mut sink = StreamBuffers::default();
    let r = client
        .call_streaming::<Echo>(
            &EchoParams {
                content: StreamIn::for_bytes(b"hello"),
            },
            Some(&mut input),
            &mut sink,
        )
        .await
        .unwrap();
    assert_eq!(r.len, 5);

    // Inside a session too: refused without breaking it.
    let mut session = client.session(vec![key()], 0, holder()).await.unwrap();
    let err = session.call::<Count>(&NoParams {}).await.unwrap_err();
    assert!(
        matches!(
            err,
            HlError::HelperSchemaMismatch {
                op: Method::PathStat,
                ..
            }
        ),
        "{err:?}"
    );
    let mut input: &[u8] = b"abc";
    let r = session
        .call_streaming::<Echo>(
            &EchoParams {
                content: StreamIn::for_bytes(b"abc"),
            },
            Some(&mut input),
            &mut sink,
        )
        .await
        .unwrap();
    assert_eq!(r.len, 3, "the session is still usable");
}

/// A helper whose hello carries no digests: a `NoDigests` warning, and calls
/// proceed unchecked.
#[tokio::test]
async fn a_hello_without_digests_warns_and_calls_proceed() {
    let ip = in_process_with(own_uid(), Some(BTreeMap::new()));
    let client = ip.client();
    let info = client.hello().await.unwrap();
    assert!(info.hello.op_digests.is_empty());
    assert!(
        info.skew.contains(&VersionSkew::NoDigests),
        "{:?}",
        info.skew
    );
    assert!(
        !info
            .skew
            .iter()
            .any(|s| matches!(s, VersionSkew::SchemaMismatch { .. })),
        "{:?}",
        info.skew
    );
    let r = client.call::<Count>(&NoParams {}).await.unwrap();
    assert_eq!(r["calls"], Value::Null, "outside a session");
}
