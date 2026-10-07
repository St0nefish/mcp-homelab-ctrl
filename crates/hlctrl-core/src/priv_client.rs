//! Client for the node helper, `hlctrl-priv` (§12.2 of
//! `docs/decisions/node-privileged-helper.md`).
//!
//! Every call is a fresh connection to the helper: one SSH session channel on
//! the pooled session, whose forced command is the node's relay
//! (`hlctrl-priv relay`, §3.2), which connects to the helper's socket and
//! copies bytes both ways. One request, any stream notifications, one final
//! response (§4.1). A [`PrivSession`] is the one exception: it keeps its
//! channel, with the locks `lock.session` acquired, until it is dropped
//! (§4.2).
//!
//! # Errors
//!
//! [`map_helper_error`] is the single boundary where a helper error becomes
//! an [`HlError`] (§4.5). Transport failures keep their [`SshError`] and
//! classify as everywhere else: a failure to reach the node or open the
//! channel is `unreachable`. A channel that ends before the first response
//! byte means the helper is not installed or not listening, and is
//! `helper_unavailable`, never `unreachable`: the relay said so with its exit
//! status ([`RELAY_EXIT_UNAVAILABLE`], or 127 from a shell that found no
//! relay), or no request was sent and the SSH session is still up. After the
//! request went out, any other end is a lost transport.
//!
//! A connection lost after the request was sent — EOF, a reset or broken
//! pipe, the SSH channel or session closing — before the final response is
//! `unreachable` with `outcome_unknown`: the helper may have carried the
//! operation out. Only a frame the live connection delivered that breaks the
//! protocol (malformed JSON, a line over its limit) is `protocol`.
//!
//! # Transports
//!
//! [`PrivTransport`] opens connections. [`RelayTransport`] is the real one;
//! [`ConnectFn`] lets tests connect a client to an in-process server over a
//! `UnixStream::pair()`, without SSH.

use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;

use hlctrl_priv::proto::frame::{FrameError, LineBuffer, limits};
use hlctrl_priv::proto::ops::{
    HelloResult, Holder, LockKey, LockSession, LockSessionParams, LockSessionResult, MetaHello,
    MetaPolicyGet, NoParams,
};
use hlctrl_priv::proto::stream::{
    STREAM_ERR, STREAM_IN, STREAM_OUT, StreamEvent, data_notifications, decode_stream_event,
    end_notification,
};
use hlctrl_priv::proto::version::{BUILD_VERSION, PROTOCOL, VersionSkew, skew};
use hlctrl_priv::proto::wire::{Request, RequestId, ServerMessage, decode_server_message};
use hlctrl_priv::proto::{ErrorKind, HelperError, Method, Op, RELAY_EXIT_UNAVAILABLE};

use crate::error::{HlError, SshError};
use crate::node_policy::NodePolicy;
use crate::ssh_pool::{HelperCaches, HelperChannel, SessionPool};

pub use hlctrl_priv::proto;

#[cfg(any(test, feature = "test-support"))]
pub mod testing;

// ---------------------------------------------------------------------------
// Error boundary (§4.5)
// ---------------------------------------------------------------------------

/// Map a helper error to the one [`HlError`] its kind corresponds to (§4.5).
///
/// Kinds with a dedicated variant get it; every other kind becomes
/// [`HlError::Helper`], which keeps the whole error.
pub fn map_helper_error(node: &str, e: HelperError) -> HlError {
    let field = |key: &str| e.data_str(key).map(str::to_string);
    match e.kind {
        ErrorKind::UnsupportedOperation => HlError::UnsupportedOperation {
            node: node.to_string(),
            op: field("op").unwrap_or_default(),
        },
        ErrorKind::Schema => HlError::Schema {
            field: field("field").unwrap_or_else(|| "params".to_string()),
            message: e.message,
        },
        ErrorKind::Denied => HlError::Denied {
            message: e.message,
            data: e.data,
        },
        ErrorKind::NotFound => HlError::NotFound {
            message: e.message,
            data: e.data,
        },
        // `data.holders` is the §9.5 shape; a helper that sent none (or a
        // shape this build cannot read) still answers `locked`.
        ErrorKind::Locked => HlError::Locked {
            holders: e
                .data
                .get("holders")
                .cloned()
                .and_then(|h| serde_json::from_value(h).ok())
                .unwrap_or_default(),
            message: e.message,
            data: e.data,
        },
        ErrorKind::StaleRead => HlError::StaleRead {
            expected: field("expected").unwrap_or_default(),
            actual: field("actual").unwrap_or_default(),
            message: e.message,
        },
        ErrorKind::ValidationFailed => HlError::ValidationFailed { message: e.message },
        ErrorKind::InvalidInput => HlError::InvalidInput { message: e.message },
        _ => HlError::Helper {
            node: node.to_string(),
            error: Box::new(e),
        },
    }
}

fn protocol_error(node: &str, message: impl Into<String>) -> HlError {
    HlError::Helper {
        node: node.to_string(),
        error: Box::new(HelperError::new(ErrorKind::Protocol, message)),
    }
}

/// A framing failure on the helper's output, keeping the limit or length as
/// data.
fn frame_error(node: &str, e: &FrameError) -> HlError {
    let error = HelperError::new(ErrorKind::Protocol, e.to_string());
    let error = match *e {
        FrameError::TooLong { limit } => error.with("limit", limit),
        FrameError::Truncated { len } => error.with("len", len),
    };
    HlError::Helper {
        node: node.to_string(),
        error: Box::new(error),
    }
}

/// The exit status of a shell that found no command to run: the node has no
/// relay binary at the forced path.
const SHELL_EXIT_NOT_FOUND: i32 = 127;

/// The connection to the helper was lost before the final response.
fn connection_lost(node: &str, how: &str, outcome_unknown: bool) -> HlError {
    let when = if outcome_unknown {
        "after the request was sent"
    } else {
        "before the request was sent"
    };
    HlError::Unreachable {
        node: node.to_string(),
        message: format!("the connection to the helper was lost {when}: {how}"),
        outcome_unknown,
    }
}

fn helper_unavailable(node: &str) -> HlError {
    HlError::Helper {
        node: node.to_string(),
        error: Box::new(HelperError::new(
            ErrorKind::HelperUnavailable,
            "the connection closed before the helper answered: \
             hlctrl-priv is not installed or not listening on this node",
        )),
    }
}

/// How long a channel that ended is given to report its exit status.
const EXIT_STATUS_WAIT: Duration = Duration::from_secs(5);

/// Whether an I/O error before the first response byte means the far end
/// closed the channel, i.e. the helper never accepted it.
fn is_closed_by_peer(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::UnexpectedEof
    )
}

// ---------------------------------------------------------------------------
// Transports
// ---------------------------------------------------------------------------

/// A helper's `meta.hello`, and where it falls short of what this client
/// needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelloInfo {
    pub hello: HelloResult,
    /// The real incompatibilities: protocol out of range, catalogue ops
    /// missing. A build-version difference alone is not one. Logged as
    /// warnings when fetched; never a refusal (§4.6).
    pub skew: Vec<VersionSkew>,
}

/// Where a node's [`HelloInfo`] is cached: one per pooled session (§4.6).
pub type HelloCell = tokio::sync::OnceCell<Arc<HelloInfo>>;

/// Where a node's [`NodePolicy`] is cached: one per pooled session (§5.5).
///
/// The cache only saves the fetch: every [`PrivClient::policy`] re-validates
/// it against the policy digest the helper reports now (`meta.hello`), and
/// refetches on a change. So a rule added on the node (a new `fs.redact`,
/// applied by the controller) takes effect on the next operation, not on the
/// next reconnect.
#[derive(Debug, Default)]
pub struct PolicyCell(std::sync::Mutex<Option<Arc<NodePolicy>>>);

impl PolicyCell {
    pub fn new() -> Self {
        Self::default()
    }

    /// The cached policy, if any.
    pub fn get(&self) -> Option<Arc<NodePolicy>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn set(&self, policy: Arc<NodePolicy>) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(policy);
    }
}

/// What keeps a connection's channel open, and reports how its far end
/// exited once the channel has ended.
#[async_trait::async_trait]
pub trait ChannelEnd: Send {
    /// The far end's exit status, once its output has ended; `None` when
    /// there is none (no process behind the connection, killed by a signal,
    /// or not reported in time).
    async fn exit_code(&mut self) -> Option<i32>;
}

/// The end of a connection with no process behind it.
struct NoProcess;

#[async_trait::async_trait]
impl ChannelEnd for NoProcess {
    async fn exit_code(&mut self) -> Option<i32> {
        None
    }
}

/// One open connection to a helper: its two directions, and what keeps it
/// open.
pub struct HelperConn {
    pub read: Box<dyn AsyncRead + Unpin + Send>,
    pub write: Box<dyn AsyncWrite + Unpin + Send>,
    end: Box<dyn ChannelEnd>,
}

impl HelperConn {
    /// A connection with no process behind it.
    pub fn new(
        read: Box<dyn AsyncRead + Unpin + Send>,
        write: Box<dyn AsyncWrite + Unpin + Send>,
    ) -> Self {
        Self {
            read,
            write,
            end: Box::new(NoProcess),
        }
    }

    /// Attach what keeps the connection open and reports its exit status.
    #[must_use]
    pub fn with_end(mut self, end: Box<dyn ChannelEnd>) -> Self {
        self.end = end;
        self
    }

    /// The far end's exit status (see [`ChannelEnd::exit_code`]).
    pub async fn exit_code(&mut self) -> Option<i32> {
        self.end.exit_code().await
    }
}

impl From<UnixStream> for HelperConn {
    fn from(stream: UnixStream) -> Self {
        let (read, write) = stream.into_split();
        Self::new(Box::new(read), Box::new(write))
    }
}

/// Opens connections to a node's helper.
#[async_trait::async_trait]
pub trait PrivTransport: Send + Sync {
    /// Open one connection.
    ///
    /// # Errors
    ///
    /// A transport failure: failing to reach the node or to open the channel
    /// is `unreachable`.
    async fn connect(&self) -> Result<HelperConn, HlError>;

    /// The `meta.hello` cache for the connection's current pooled session.
    ///
    /// # Errors
    ///
    /// As [`connect`](Self::connect).
    async fn hello_cache(&self) -> Result<Arc<HelloCell>, HlError>;

    /// The `meta.policy_get` cache for the connection's current pooled
    /// session.
    ///
    /// # Errors
    ///
    /// As [`connect`](Self::connect).
    async fn policy_cache(&self) -> Result<Arc<PolicyCell>, HlError>;

    /// Whether the session under the connections is gone: asked when a
    /// connection closed before any response byte, to tell a helper that is
    /// not there (the session is up) from a lost transport. A transport with
    /// no session under it never loses one.
    async fn session_lost(&self) -> bool {
        false
    }
}

/// Connects through a session channel on the pooled session for
/// `(user, host)`, whose forced command is the node's relay (§3.2). Each
/// connection is its own channel; the session's hello and policy caches are
/// replaced when the pooled session reconnects.
pub struct RelayTransport {
    pool: Arc<SessionPool>,
    user: String,
    host: String,
}

impl RelayTransport {
    pub fn new(pool: Arc<SessionPool>, user: impl Into<String>, host: impl Into<String>) -> Self {
        Self {
            pool,
            user: user.into(),
            host: host.into(),
        }
    }

    async fn caches(&self) -> Result<HelperCaches, HlError> {
        Ok(self.pool.helper_caches(&self.user, &self.host).await?)
    }
}

/// The relay channel's child, which keeps the channel open, and its channel
/// permit.
struct RelayEnd {
    child: Option<openssh::Child<Arc<openssh::Session>>>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

#[async_trait::async_trait]
impl ChannelEnd for RelayEnd {
    async fn exit_code(&mut self) -> Option<i32> {
        let child = self.child.take()?;
        match tokio::time::timeout(EXIT_STATUS_WAIT, child.wait()).await {
            Ok(Ok(status)) => status.code(),
            _ => None,
        }
    }
}

#[async_trait::async_trait]
impl PrivTransport for RelayTransport {
    async fn connect(&self) -> Result<HelperConn, HlError> {
        let HelperChannel {
            stdin,
            stdout,
            child,
            permit,
        } = self.pool.helper_channel(&self.user, &self.host).await?;
        Ok(
            HelperConn::new(Box::new(stdout), Box::new(stdin)).with_end(Box::new(RelayEnd {
                child: Some(child),
                _permit: permit,
            })),
        )
    }

    async fn hello_cache(&self) -> Result<Arc<HelloCell>, HlError> {
        Ok(self.caches().await?.hello)
    }

    async fn policy_cache(&self) -> Result<Arc<PolicyCell>, HlError> {
        Ok(self.caches().await?.policy)
    }

    async fn session_lost(&self) -> bool {
        !self.pool.session_alive(&self.user, &self.host).await
    }
}

/// A transport that calls a function for each connection: for tests that
/// run the helper in-process over a `UnixStream::pair()`. Its hello cache
/// lives as long as the transport.
pub struct ConnectFn<F> {
    connect: F,
    hello: Arc<HelloCell>,
    policy: Arc<PolicyCell>,
}

impl<F> ConnectFn<F>
where
    F: Fn() -> std::io::Result<UnixStream> + Send + Sync,
{
    pub fn new(connect: F) -> Self {
        Self {
            connect,
            hello: Arc::new(HelloCell::new()),
            policy: Arc::new(PolicyCell::new()),
        }
    }
}

#[async_trait::async_trait]
impl<F> PrivTransport for ConnectFn<F>
where
    F: Fn() -> std::io::Result<UnixStream> + Send + Sync,
{
    async fn connect(&self) -> Result<HelperConn, HlError> {
        (self.connect)().map(HelperConn::from).map_err(HlError::Io)
    }

    async fn hello_cache(&self) -> Result<Arc<HelloCell>, HlError> {
        Ok(self.hello.clone())
    }

    async fn policy_cache(&self) -> Result<Arc<PolicyCell>, HlError> {
        Ok(self.policy.clone())
    }
}

/// The transport of a runner with no route to a helper: every connection
/// fails with `helper_unavailable`. What
/// [`SshRunner::priv_client`](crate::ssh::SshRunner::priv_client) hands out
/// by default.
pub struct NoHelper {
    node: String,
}

impl NoHelper {
    pub fn new(node: impl Into<String>) -> Self {
        Self { node: node.into() }
    }
}

#[async_trait::async_trait]
impl PrivTransport for NoHelper {
    async fn connect(&self) -> Result<HelperConn, HlError> {
        Err(HlError::Helper {
            node: self.node.clone(),
            error: Box::new(HelperError::new(
                ErrorKind::HelperUnavailable,
                "this runner has no route to a node helper",
            )),
        })
    }

    async fn hello_cache(&self) -> Result<Arc<HelloCell>, HlError> {
        Ok(Arc::new(HelloCell::new()))
    }

    async fn policy_cache(&self) -> Result<Arc<PolicyCell>, HlError> {
        Ok(Arc::new(PolicyCell::new()))
    }
}

// ---------------------------------------------------------------------------
// Streams
// ---------------------------------------------------------------------------

/// Receives output stream chunks (streams 1 and 2) as they arrive. The bytes
/// are raw; a consumer splitting lines uses `hlctrl_core::line` (§4.3).
pub trait StreamSink: Send {
    fn on_data(&mut self, stream: u8, bytes: &[u8]);
}

/// Collects both output streams.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct StreamBuffers {
    pub out: Vec<u8>,
    pub err: Vec<u8>,
}

impl StreamSink for StreamBuffers {
    fn on_data(&mut self, stream: u8, bytes: &[u8]) {
        match stream {
            STREAM_OUT => self.out.extend_from_slice(bytes),
            _ => self.err.extend_from_slice(bytes),
        }
    }
}

/// An input stream's source (stream 0).
pub type StreamInput<'a> = &'a mut (dyn AsyncRead + Unpin + Send);

// ---------------------------------------------------------------------------
// Connection
// ---------------------------------------------------------------------------

struct Reader {
    node: String,
    transport: Arc<dyn PrivTransport>,
    read: Box<dyn AsyncRead + Unpin + Send>,
    /// Keeps the channel open; asked for the relay's exit status when the
    /// channel ends before any response byte.
    end: Box<dyn ChannelEnd>,
    buf: LineBuffer,
    received_any: bool,
    /// The current request was written whole: from here on, a lost
    /// connection leaves its outcome unknown.
    request_sent: bool,
    /// The last call ended in a helper error after which the helper keeps
    /// the connection open. Anything else that fails a call — a closing
    /// error, a transport or protocol failure — leaves a session unusable.
    answered_open: bool,
}

struct Writer {
    node: String,
    write: Box<dyn AsyncWrite + Unpin + Send>,
}

impl Reader {
    async fn next_message(&mut self) -> Result<ServerMessage, HlError> {
        let mut chunk = vec![0u8; 64 * 1024];
        loop {
            match self.buf.next_line(limits::RESPONSE_LINE) {
                Ok(Some(line)) => {
                    return decode_server_message(&line)
                        .map_err(|e| map_helper_error(&self.node, e));
                }
                Ok(None) => {}
                Err(e) => return Err(frame_error(&self.node, &e)),
            }
            match self.read.read(&mut chunk).await {
                Ok(0) => return Err(self.closed("the connection closed").await),
                Ok(n) => {
                    self.received_any = true;
                    self.buf.extend(&chunk[..n]);
                }
                Err(e) if is_closed_by_peer(&e) || self.request_sent => {
                    return Err(self.closed(&e.to_string()).await);
                }
                Err(e) => return Err(HlError::Io(e)),
            }
        }
    }

    /// The connection ended before the final response. Before any response
    /// byte, the relay's exit [`RELAY_EXIT_UNAVAILABLE`] or
    /// [`SHELL_EXIT_NOT_FOUND`] means the helper never took the call —
    /// `helper_unavailable`. Any other end, once the request went out, is a
    /// lost transport with its outcome unknown: the helper may have died
    /// mid-operation. Only when no request was sent does a session that is
    /// still up also mean `helper_unavailable`.
    async fn closed(&mut self, how: &str) -> HlError {
        if !self.received_any {
            let relay_unavailable = matches!(
                self.end.exit_code().await,
                Some(c) if c == i32::from(RELAY_EXIT_UNAVAILABLE) || c == SHELL_EXIT_NOT_FOUND
            );
            if relay_unavailable || (!self.request_sent && !self.transport.session_lost().await) {
                return helper_unavailable(&self.node);
            }
        }
        connection_lost(&self.node, how, self.request_sent)
    }

    /// Read until the final response for `id`, handing output chunks to
    /// `sink`.
    async fn read_until_final(
        &mut self,
        id: RequestId,
        method: Method,
        mut sink: Option<&mut dyn StreamSink>,
    ) -> Result<Value, HlError> {
        loop {
            match self.next_message().await? {
                ServerMessage::Notification(n) => match decode_stream_event(&n) {
                    Some(Ok(StreamEvent::Data {
                        id: nid,
                        stream,
                        bytes,
                    })) if nid == id && (stream == STREAM_OUT || stream == STREAM_ERR) => {
                        match sink.as_deref_mut() {
                            Some(s) => s.on_data(stream, &bytes),
                            None => {
                                return Err(protocol_error(
                                    &self.node,
                                    format!(
                                        "{method} sent output stream {stream}, which this call does not read"
                                    ),
                                ));
                            }
                        }
                    }
                    Some(Ok(_)) => {
                        return Err(protocol_error(
                            &self.node,
                            "stream notification for another call or stream",
                        ));
                    }
                    Some(Err(e)) => return Err(protocol_error(&self.node, e.message)),
                    None => {
                        return Err(protocol_error(
                            &self.node,
                            format!("unexpected notification {:?}", n.method),
                        ));
                    }
                },
                ServerMessage::Response(r) => {
                    if r.id.is_some_and(|rid| rid != id) || (r.id.is_none() && r.outcome.is_ok()) {
                        return Err(protocol_error(&self.node, "response for another request"));
                    }
                    return match r.outcome {
                        Ok(v) => Ok(v),
                        Err(mut e) => {
                            // The helper's own word on whether it closes
                            // (§4.5): the same rule it applied.
                            self.answered_open = !e.connection_closed();
                            if e.kind == ErrorKind::UnsupportedOperation
                                && e.data_str("op").is_none()
                            {
                                e = e.with("op", method.as_str());
                            }
                            Err(map_helper_error(&self.node, e))
                        }
                    };
                }
            }
        }
    }
}

impl Writer {
    async fn send(&mut self, line: &[u8]) -> Result<(), HlError> {
        self.write.write_all(line).await.map_err(HlError::Io)
    }

    async fn send_input(
        &mut self,
        id: RequestId,
        input: &mut (dyn AsyncRead + Unpin + Send),
    ) -> Result<(), InputFailure> {
        let mut chunk = vec![0u8; limits::STREAM_CHUNK];
        loop {
            let n = input.read(&mut chunk).await.map_err(InputFailure::Local)?;
            if n == 0 {
                break;
            }
            for note in data_notifications(id, STREAM_IN, &chunk[..n]) {
                self.send(&note.to_line())
                    .await
                    .map_err(InputFailure::Socket)?;
            }
        }
        self.send(&end_notification(id, STREAM_IN).to_line())
            .await
            .map_err(InputFailure::Socket)
    }
}

/// Why sending an input stream stopped.
enum InputFailure {
    /// Reading the caller's source failed: the call cannot go on, and the
    /// error is the answer.
    Local(std::io::Error),
    /// Writing to the helper failed: the helper may have answered already,
    /// so the read decides.
    Socket(HlError),
}

/// One request on an open connection, through its final response.
async fn exchange(
    reader: &mut Reader,
    writer: &mut Writer,
    id: RequestId,
    method: Method,
    params: Map<String, Value>,
    input: Option<StreamInput<'_>>,
    sink: Option<&mut dyn StreamSink>,
) -> Result<Value, HlError> {
    reader.answered_open = false;
    reader.request_sent = false;
    let request = Request {
        id,
        method: method.as_str().to_string(),
        params: Some(params),
    };
    // The helper may answer and close before reading the request — the peer
    // check refuses before reading a byte (§3.4) — so a write the peer
    // closed is not the answer: the response may already be waiting. The
    // read decides; it reports `helper_unavailable` if nothing arrived.
    match writer.send(&request.to_line()).await {
        Ok(()) => reader.request_sent = true,
        Err(HlError::Io(e)) if is_closed_by_peer(&e) => {
            tracing::debug!(node = %writer.node, "{method} request write: {e}");
            return reader.read_until_final(id, method, sink).await;
        }
        Err(e) => return Err(e),
    }
    let Some(input) = input else {
        return reader.read_until_final(id, method, sink).await;
    };
    let node = writer.node.clone();
    let read = reader.read_until_final(id, method, sink);
    let write = writer.send_input(id, input);
    tokio::pin!(read, write);
    let mut writing = true;
    loop {
        tokio::select! {
            r = &mut read => return r,
            w = &mut write, if writing => {
                writing = false;
                match w {
                    Ok(()) => {}
                    // The caller's own source failed: that is the answer.
                    Err(InputFailure::Local(source)) => {
                        return Err(HlError::InputStream { node, source });
                    }
                    // A write failure is not the answer: the helper may
                    // already have sent an error response explaining why it
                    // stopped reading, so the read decides.
                    Err(InputFailure::Socket(e)) => {
                        tracing::debug!(node = %node, "{method} input stream stopped: {e}");
                    }
                }
            }
        }
    }
}

async fn open(transport: &Arc<dyn PrivTransport>, node: &str) -> Result<(Reader, Writer), HlError> {
    let HelperConn { read, write, end } = transport.connect().await?;
    Ok((
        Reader {
            node: node.to_string(),
            transport: transport.clone(),
            read,
            end,
            buf: LineBuffer::new(),
            received_any: false,
            request_sent: false,
            answered_open: false,
        },
        Writer {
            node: node.to_string(),
            write,
        },
    ))
}

fn encode_params<P: Serialize>(params: &P) -> Result<Map<String, Value>, HlError> {
    match serde_json::to_value(params) {
        Ok(Value::Object(m)) => Ok(m),
        Ok(_) => Err(HlError::Schema {
            field: "params".to_string(),
            message: "params must serialize to an object".to_string(),
        }),
        Err(e) => Err(HlError::Schema {
            field: "params".to_string(),
            message: e.to_string(),
        }),
    }
}

fn decode_result<R: DeserializeOwned>(node: &str, method: Method, v: Value) -> Result<R, HlError> {
    serde_json::from_value(v).map_err(|e| {
        protocol_error(
            node,
            format!("{method} result does not match its shape: {e}"),
        )
    })
}

async fn with_timeout<T>(
    node: &str,
    timeout: Option<Duration>,
    fut: impl Future<Output = Result<T, HlError>>,
) -> Result<T, HlError> {
    match timeout {
        None => fut.await,
        Some(t) => tokio::time::timeout(t, fut).await.unwrap_or_else(|_| {
            Err(SshError::Timeout {
                node: node.to_string(),
            }
            .into())
        }),
    }
}

// ---------------------------------------------------------------------------
// PrivClient
// ---------------------------------------------------------------------------

/// A client for one node's helper.
pub struct PrivClient {
    node: String,
    transport: Arc<dyn PrivTransport>,
    call_timeout: Option<Duration>,
}

impl PrivClient {
    /// A client over `transport`, labelling errors with `node`. Calls have
    /// no timeout until [`with_call_timeout`](Self::with_call_timeout).
    pub fn new(node: impl Into<String>, transport: Arc<dyn PrivTransport>) -> Self {
        Self {
            node: node.into(),
            transport,
            call_timeout: None,
        }
    }

    /// The client for `host`'s helper, over the pooled session for
    /// `(user, host)`, one relay channel per connection (§3.2). Calls are
    /// bounded by the pool's command timeout.
    pub fn for_node(pool: &Arc<SessionPool>, user: &str, host: &str) -> Self {
        let timeout = pool
            .opts()
            .command_timeout
            .unwrap_or(crate::ssh::DEFAULT_COMMAND_TIMEOUT);
        Self::new(
            host,
            Arc::new(RelayTransport::new(pool.clone(), user, host)),
        )
        .with_call_timeout(Some(timeout))
    }

    /// Bound each [`call`](Self::call) and each session request; a call
    /// that runs over is `SshError::Timeout` (so `unreachable`). Streaming
    /// calls are never bounded: `docker.logs --follow` has no end.
    #[must_use]
    pub fn with_call_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.call_timeout = timeout;
        self
    }

    pub fn node(&self) -> &str {
        &self.node
    }

    /// One call, on its own connection.
    ///
    /// # Errors
    ///
    /// The helper's error mapped by [`map_helper_error`], or a transport
    /// failure.
    pub async fn call<O: Op>(&self, params: &O::Params) -> Result<O::Result, HlError> {
        with_timeout(&self.node, self.call_timeout, async {
            let (mut r, mut w) = open(&self.transport, &self.node).await?;
            let v = exchange(
                &mut r,
                &mut w,
                1,
                O::METHOD,
                encode_params(params)?,
                None,
                None,
            )
            .await?;
            decode_result(&self.node, O::METHOD, v)
        })
        .await
    }

    /// One call with an input stream (stream 0) and/or output streams
    /// (1 and 2). `input` must produce exactly the bytes the params declare
    /// (`StreamIn`).
    ///
    /// # Errors
    ///
    /// As [`call`](Self::call).
    pub async fn call_streaming<O: Op>(
        &self,
        params: &O::Params,
        input: Option<StreamInput<'_>>,
        sink: &mut dyn StreamSink,
    ) -> Result<O::Result, HlError> {
        let (mut r, mut w) = open(&self.transport, &self.node).await?;
        let v = exchange(
            &mut r,
            &mut w,
            1,
            O::METHOD,
            encode_params(params)?,
            input,
            Some(sink),
        )
        .await?;
        decode_result(&self.node, O::METHOD, v)
    }

    /// Open a session holding `keys` (§4.2, §9.4). Its locks are released
    /// when the [`PrivSession`] is dropped.
    ///
    /// # Errors
    ///
    /// As [`call`](Self::call); `locked` when the keys were not acquired
    /// within `wait_ms`.
    pub async fn session(
        &self,
        keys: Vec<LockKey>,
        wait_ms: u32,
        holder: Holder,
    ) -> Result<PrivSession, HlError> {
        let params = LockSessionParams {
            keys,
            wait_ms,
            holder,
        };
        with_timeout(&self.node, self.call_timeout, async {
            let (mut reader, mut writer) = open(&self.transport, &self.node).await?;
            let v = exchange(
                &mut reader,
                &mut writer,
                1,
                Method::LockSession,
                encode_params(&params)?,
                None,
                None,
            )
            .await?;
            let held: LockSessionResult =
                decode_result(&self.node, <LockSession as Op>::METHOD, v)?;
            Ok(PrivSession {
                node: self.node.clone(),
                reader,
                writer,
                next_id: 2,
                held,
                broken: false,
                call_timeout: self.call_timeout,
            })
        })
        .await
    }

    /// The helper's `meta.hello` and its incompatibilities with this client,
    /// fetched once per pooled session and cached there (§4.6) — every client
    /// of the same session shares it, and a reconnected session fetches anew.
    /// An incompatibility (protocol out of range, catalogue ops missing) is
    /// logged as a warning when fetched; a build-version difference alone is
    /// logged at debug. Neither refuses anything.
    ///
    /// # Errors
    ///
    /// As [`call`](Self::call).
    pub async fn hello(&self) -> Result<Arc<HelloInfo>, HlError> {
        let cell = self.transport.hello_cache().await?;
        let info = cell
            .get_or_try_init(|| async {
                let hello = self.call::<MetaHello>(&NoParams {}).await?;
                let skew = skew(PROTOCOL, Method::ALL, &hello);
                for s in &skew {
                    tracing::warn!(node = %self.node, "hlctrl-priv incompatibility: {s}");
                }
                if hello.helper_version != BUILD_VERSION {
                    tracing::debug!(
                        node = %self.node,
                        helper = %hello.helper_version,
                        client = BUILD_VERSION,
                        "hlctrl-priv build differs from this client"
                    );
                }
                Ok::<_, HlError>(Arc::new(HelloInfo { hello, skew }))
            })
            .await?;
        Ok(info.clone())
    }

    /// The node's policy (`meta.policy_get`), validated and compiled into the
    /// controller's guard.
    ///
    /// Re-validated on every call, so each operation runs on the policy the
    /// node has now: `meta.hello` reports the current policy digest, and the
    /// policy cached for the pooled session (§5.5) is used only while its
    /// digest matches; otherwise it is fetched again and the cache replaced.
    /// The controller applies part of the policy itself (the path guard,
    /// `fs.redact`), so a stale copy would let a rule added on the node go
    /// unenforced.
    ///
    /// # Errors
    ///
    /// As [`call`](Self::call); [`HlError::NodePolicy`] when the policy does
    /// not validate on the controller.
    pub async fn policy(&self) -> Result<Arc<NodePolicy>, HlError> {
        let cell = self.transport.policy_cache().await?;
        let current = self.call::<MetaHello>(&NoParams {}).await?.policy_digest;
        if let Some(cached) = cell.get()
            && cached.digest() == current
        {
            return Ok(cached);
        }
        let result = self.call::<MetaPolicyGet>(&NoParams {}).await?;
        let policy = Arc::new(NodePolicy::from_result(&self.node, result)?);
        cell.set(policy.clone());
        Ok(policy)
    }
}

// ---------------------------------------------------------------------------
// PrivSession
// ---------------------------------------------------------------------------

/// An open session (§4.2): one connection, strictly sequential requests,
/// holding the keys of its `lock.session`. Dropping it closes the connection,
/// which ends the session and releases the locks.
pub struct PrivSession {
    node: String,
    // Dropped in this order: the write side first, so the helper sees the
    // half-close, then the reader with the channel itself.
    writer: Writer,
    reader: Reader,
    next_id: RequestId,
    held: LockSessionResult,
    broken: bool,
    call_timeout: Option<Duration>,
}

impl PrivSession {
    /// What `lock.session` acquired.
    pub fn held(&self) -> &LockSessionResult {
        &self.held
    }

    /// One call inside the session.
    ///
    /// # Errors
    ///
    /// As [`PrivClient::call`]. After a transport or protocol failure the
    /// session is unusable, and every later call fails with `protocol`.
    pub async fn call<O: Op>(&mut self, params: &O::Params) -> Result<O::Result, HlError> {
        let timeout = self.call_timeout;
        let node = self.node.clone();
        with_timeout(&node, timeout, self.call_inner::<O>(params, None, None)).await
    }

    /// One streaming call inside the session.
    ///
    /// # Errors
    ///
    /// As [`call`](Self::call).
    pub async fn call_streaming<O: Op>(
        &mut self,
        params: &O::Params,
        input: Option<StreamInput<'_>>,
        sink: &mut dyn StreamSink,
    ) -> Result<O::Result, HlError> {
        self.call_inner::<O>(params, input, Some(sink)).await
    }

    async fn call_inner<O: Op>(
        &mut self,
        params: &O::Params,
        input: Option<StreamInput<'_>>,
        sink: Option<&mut dyn StreamSink>,
    ) -> Result<O::Result, HlError> {
        if self.broken {
            return Err(protocol_error(
                &self.node,
                "the session's connection is closed",
            ));
        }
        let id = self.next_id;
        self.next_id += 1;
        // Marked broken until the exchange completes, so a call abandoned by
        // a timeout or a dropped future leaves the session unusable.
        self.broken = true;
        let result = exchange(
            &mut self.reader,
            &mut self.writer,
            id,
            O::METHOD,
            encode_params(params)?,
            input,
            sink,
        )
        .await;
        // Broken after any failure except a helper error the helper itself
        // said it keeps the connection open after (`HelperError::
        // connection_closed`, the rule the helper applied).
        self.broken = result.is_err() && !self.reader.answered_open;
        decode_result(&self.node, O::METHOD, result?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn err(kind: ErrorKind) -> HelperError {
        HelperError::new(kind, "msg")
    }

    #[test]
    fn every_kind_maps_to_one_hl_error() {
        let n = "node1";
        assert!(matches!(
            map_helper_error(n, HelperError::unsupported_operation("zfs.pools")),
            HlError::UnsupportedOperation { node, op } if node == n && op == "zfs.pools"
        ));
        assert!(matches!(
            map_helper_error(n, HelperError::schema("path", "bad")),
            HlError::Schema { field, message } if field == "path" && message == "bad"
        ));
        assert!(matches!(
            map_helper_error(n, err(ErrorKind::Denied)),
            HlError::Denied { .. }
        ));
        assert!(matches!(
            map_helper_error(n, err(ErrorKind::NotFound)),
            HlError::NotFound { .. }
        ));
        assert!(matches!(
            map_helper_error(n, err(ErrorKind::Locked)),
            HlError::Locked { .. }
        ));
        assert!(matches!(
            map_helper_error(
                n,
                err(ErrorKind::StaleRead).with("expected", "a").with("actual", "absent")
            ),
            HlError::StaleRead { expected, actual, .. } if expected == "a" && actual == "absent"
        ));
        assert!(matches!(
            map_helper_error(n, err(ErrorKind::ValidationFailed)),
            HlError::ValidationFailed { .. }
        ));
        assert!(matches!(
            map_helper_error(n, err(ErrorKind::InvalidInput)),
            HlError::InvalidInput { .. }
        ));
        for kind in [
            ErrorKind::ParseError,
            ErrorKind::InvalidRequest,
            ErrorKind::Internal,
            ErrorKind::BindDenied,
            ErrorKind::Conflict,
            ErrorKind::Unavailable,
            ErrorKind::LimitExceeded,
            ErrorKind::CommandFailed,
            ErrorKind::Unauthorized,
            ErrorKind::LockViolation,
            ErrorKind::Io,
            ErrorKind::HelperUnavailable,
            ErrorKind::Protocol,
            ErrorKind::Unrecognized,
        ] {
            let e = err(kind).with("x", 1);
            match map_helper_error(n, e.clone()) {
                HlError::Helper { node, error } => {
                    assert_eq!(node, n);
                    assert_eq!(*error, e, "{kind} kept whole");
                }
                other => panic!("{kind} mapped to {other:?}"),
            }
        }
    }

    #[test]
    fn denied_not_found_and_locked_keep_their_data() {
        let denied = err(ErrorKind::Denied)
            .with("rule", "block_paths")
            .with("target", "/srv/x");
        assert!(matches!(
            map_helper_error("n", denied),
            HlError::Denied { data, .. } if data["rule"] == "block_paths" && data["target"] == "/srv/x"
        ));
        assert!(matches!(
            map_helper_error("n", err(ErrorKind::NotFound).with("target", "/srv/y")),
            HlError::NotFound { data, .. } if data["target"] == "/srv/y"
        ));
        let locked = err(ErrorKind::Locked)
            .with(
                "key",
                json!({"kind": "project", "name": "web", "mode": "ex"}),
            )
            .with("holders_known", true)
            .with(
                "holders",
                json!([{
                    "key": {"kind": "project", "name": "web"},
                    "mode": "ex",
                    "pid": 412,
                    "holder": {"tool": "mcp", "op": "compose.up"},
                    "since": "2026-10-06T12:00:00Z"
                }]),
            );
        match map_helper_error("n", locked) {
            HlError::Locked { holders, data, .. } => {
                assert_eq!(holders.len(), 1);
                assert_eq!(holders[0].pid, 412);
                assert_eq!(holders[0].holder.as_ref().unwrap().op, "compose.up");
                assert_eq!(data["key"]["name"], "web");
                assert_eq!(data["holders_known"], true);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn helper_error_is_the_source_of_hl_error() {
        let e = map_helper_error("n", err(ErrorKind::Conflict).with("reason", "hardlinked"));
        let source = std::error::Error::source(&e).expect("a source");
        let helper = source
            .downcast_ref::<Box<HelperError>>()
            .map(|b| &**b)
            .or_else(|| source.downcast_ref::<HelperError>())
            .expect("the HelperError");
        assert_eq!(helper.data.get("reason"), Some(&json!("hardlinked")));
    }

    #[test]
    fn helper_unavailable_is_never_unreachable() {
        assert!(matches!(
            helper_unavailable("n"),
            HlError::Helper { error, .. } if error.kind == ErrorKind::HelperUnavailable
        ));
    }
}
