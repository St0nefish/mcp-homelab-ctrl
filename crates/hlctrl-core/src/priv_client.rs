//! Client for the node helper, `hlctrl-priv` (§12.2 of
//! `docs/node-privileged-helper.md`).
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
use std::time::{Duration, Instant};

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;

use hlctrl_priv::baseline::item::Item;
use hlctrl_priv::proto::docker_ops::{
    BaselineAddItem, BaselineAddParams, BaselineAddResult, BaselineChangeResult,
    BaselineForgetParams, BaselineForgetResult, BaselineRemoveParams, BaselineSetParams,
    ComposeBaselineAdd, ComposeBaselineForget, ComposeBaselineRemove, ComposeBaselineSet,
};
use hlctrl_priv::proto::frame::{FrameError, LineBuffer, limits};
use hlctrl_priv::proto::ops::{
    HelloResult, HelperUpdate, HelperUpdateParams, HelperUpdateResult, HelperUpdateStatus,
    HelperUpdateStatusResult, HelperVersion, Holder, LockKey, LockSession, LockSessionParams,
    LockSessionResult, MetaHello, MetaPolicyGet, NoParams, PolicySync,
};
use hlctrl_priv::proto::role::Role;
use hlctrl_priv::proto::stream::{
    STREAM_ERR, STREAM_IN, STREAM_OUT, StreamEvent, data_notifications, decode_stream_event,
    end_notification,
};
use hlctrl_priv::proto::types::{LockName, ProjectName, ServiceName};
use hlctrl_priv::proto::version::{BUILD_VERSION, OpSchemaMismatch, PROTOCOL, VersionSkew, skew};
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
    /// missing, no schema digests, ops whose schemas differ. A build-version
    /// difference alone is not one. Logged as warnings when fetched; an op of
    /// a schema mismatch marked `refused` is refused by every call (§4.6).
    pub skew: Vec<VersionSkew>,
}

impl HelloInfo {
    /// `hello` and its skew against this build.
    pub fn new(hello: HelloResult) -> Self {
        let skew = skew(PROTOCOL, Method::ALL, &hello);
        Self { hello, skew }
    }

    /// Why `op` is refused on this helper, if it is.
    pub fn refusal(&self, op: Method) -> Option<&OpSchemaMismatch> {
        self.skew
            .iter()
            .flat_map(VersionSkew::refused_ops)
            .find(|o| o.op == op)
    }

    /// Whether a call of `op` checked against this hello should first
    /// re-fetch `meta.hello`: the op is refused, or the helper reported no
    /// digests, so this hello may describe a helper binary that has since
    /// been replaced. `meta.hello` itself never needs it.
    fn may_be_stale_for(&self, op: Method) -> bool {
        op != Method::MetaHello
            && (self.refusal(op).is_some() || self.skew.contains(&VersionSkew::NoDigests))
    }

    /// Whether a session bound to this hello should first re-fetch
    /// `meta.hello`: it refuses any op, or the helper reported no digests.
    /// A session is checked against the hello it opened with for its whole
    /// life, so it is revalidated for every op, not only `lock.session`.
    fn may_be_stale(&self) -> bool {
        self.skew.contains(&VersionSkew::NoDigests)
            || self
                .skew
                .iter()
                .flat_map(VersionSkew::refused_ops)
                .next()
                .is_some()
    }

    /// `Ok` unless `op` is refused on `node`'s helper; then the typed
    /// refusal, before anything is sent.
    ///
    /// # Errors
    ///
    /// [`HlError::HelperSchemaMismatch`].
    pub fn check(&self, node: &str, op: Method) -> Result<(), HlError> {
        match self.refusal(op) {
            None => Ok(()),
            Some(m) => Err(HlError::HelperSchemaMismatch {
                node: node.to_string(),
                op,
                helper_version: self.hello.helper_version.clone(),
                client_version: BUILD_VERSION.to_string(),
                params: m.params,
                result: m.result,
            }),
        }
    }
}

/// Where a node's [`HelloInfo`] is cached: one per pooled session (§4.6).
///
/// The cached hello is replaced, not only filled: every
/// [`PrivClient::policy`] stores the hello it fetched, and a call the cached
/// hello would refuse (or one checked against a hello without digests)
/// re-fetches it first, at most once per call and at most once per
/// [`PrivClient::with_hello_refresh_interval`] per cell. So a helper binary
/// replaced under a live pooled session is picked up without a reconnect.
/// A [`PrivSession`] does not read the cell after it opens: it is bound to
/// the hello it was opened with.
#[derive(Debug, Default)]
pub struct HelloCell {
    slot: std::sync::Mutex<Option<HelloSlot>>,
    /// Held while fetching, so concurrent callers share one fetch.
    fetching: tokio::sync::Mutex<()>,
}

#[derive(Debug, Clone)]
struct HelloSlot {
    info: Arc<HelloInfo>,
    fetched: Instant,
}

impl HelloCell {
    pub fn new() -> Self {
        Self::default()
    }

    /// The cached hello, if any.
    pub fn get(&self) -> Option<Arc<HelloInfo>> {
        self.slot().map(|s| s.info)
    }

    /// Cache `info`, replacing any hello cached before, as fetched now.
    pub fn set(&self, info: Arc<HelloInfo>) {
        *self
            .slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(HelloSlot {
            info,
            fetched: Instant::now(),
        });
    }

    fn slot(&self) -> Option<HelloSlot> {
        self.slot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// The least time between two re-fetches of a cached hello prompted by a
/// refused call or a hello without digests (see [`HelloCell`]).
pub const HELLO_REFRESH_INTERVAL: Duration = Duration::from_secs(10);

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

    /// Forget the cached policy, so the next [`PrivClient::policy`] fetches
    /// it whatever digest `meta.hello` reports.
    pub fn clear(&self) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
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
    hello_refresh_interval: Duration,
}

impl PrivClient {
    /// A client over `transport`, labelling errors with `node`. Calls have
    /// no timeout until [`with_call_timeout`](Self::with_call_timeout).
    pub fn new(node: impl Into<String>, transport: Arc<dyn PrivTransport>) -> Self {
        Self {
            node: node.into(),
            transport,
            call_timeout: None,
            hello_refresh_interval: HELLO_REFRESH_INTERVAL,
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

    /// The bound of each call; `None` when calls are not bounded.
    pub fn call_timeout(&self) -> Option<Duration> {
        self.call_timeout
    }

    /// The least time between two re-fetches of the cached hello prompted by
    /// a refused call or a hello without digests (default
    /// [`HELLO_REFRESH_INTERVAL`]; see [`HelloCell`]).
    #[must_use]
    pub fn with_hello_refresh_interval(mut self, interval: Duration) -> Self {
        self.hello_refresh_interval = interval;
        self
    }

    pub fn node(&self) -> &str {
        &self.node
    }

    /// One call, on its own connection. Refused before anything is sent when
    /// the helper's schemas for the op differ from this build's (§4.6; the
    /// helper's `meta.hello` is fetched first, cached per pooled session, and
    /// re-fetched once before a refusal, see [`HelloCell`]).
    ///
    /// # Errors
    ///
    /// [`HlError::HelperSchemaMismatch`] for a refused op; the helper's error
    /// mapped by [`map_helper_error`], or a transport failure.
    pub async fn call<O: Op>(&self, params: &O::Params) -> Result<O::Result, HlError> {
        self.check_op(O::METHOD).await?;
        self.call_unchecked::<O>(params).await
    }

    /// Refuse `op` when this node's helper has differing schemas for it.
    /// `meta.hello` is never refused: it is how the client learns this.
    async fn check_op(&self, op: Method) -> Result<(), HlError> {
        if op == Method::MetaHello {
            return Ok(());
        }
        self.checked_hello(op).await.map(drop)
    }

    /// The hello `op` is checked against, revalidated when it may be stale
    /// for `op`; the typed refusal when it refuses `op`.
    async fn checked_hello(&self, op: Method) -> Result<Arc<HelloInfo>, HlError> {
        let seen = self.hello().await?;
        let stale = seen.may_be_stale_for(op);
        let hello = self.revalidate(seen, op, stale).await?;
        hello.check(&self.node, op)?;
        Ok(hello)
    }

    /// `seen` (the hello `op` was about to be checked against), or a fresher
    /// one when `stale` (`seen` may describe a replaced helper binary): the
    /// hello another caller stored since `seen`, else a re-fetched one unless
    /// the cached hello is younger than the refresh interval. At most one
    /// fetch; a hello that is not stale costs none. A failed re-fetch falls
    /// back to `seen` when `seen` does not refuse `op`.
    async fn revalidate(
        &self,
        seen: Arc<HelloInfo>,
        op: Method,
        stale: bool,
    ) -> Result<Arc<HelloInfo>, HlError> {
        if !stale {
            return Ok(seen);
        }
        let cell = self.transport.hello_cache().await?;
        // Read the slot before queueing on the fetch lock: within the
        // interval, or after another caller stored a newer hello, there is
        // nothing to fetch and nothing to wait for.
        let fresh = |s: &HelloSlot| {
            !Arc::ptr_eq(&s.info, &seen) || s.fetched.elapsed() < self.hello_refresh_interval
        };
        if let Some(s) = cell.slot().filter(fresh) {
            return Ok(s.info);
        }
        let _fetching = cell.fetching.lock().await;
        if let Some(s) = cell.slot().filter(fresh) {
            return Ok(s.info);
        }
        match self.fetch_hello(&cell).await {
            // A hello without digests refuses nothing, so a failed re-fetch
            // (a busy channel cap, a timeout) must not fail a call that
            // proceeds unchecked.
            Err(e) if seen.refusal(op).is_none() => {
                tracing::debug!(node = %self.node, "meta.hello re-fetch failed, using the cached hello: {e}");
                Ok(seen)
            }
            r => r,
        }
    }

    /// [`call`](Self::call) without the schema check.
    async fn call_unchecked<O: Op>(&self, params: &O::Params) -> Result<O::Result, HlError> {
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
        self.check_op(O::METHOD).await?;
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
    /// The session is bound to the hello current when it opens (§4.6): the
    /// cached hello, revalidated first when it refuses any op or carries no
    /// digests, and fetched or revalidated before the session's own
    /// connection is opened, so it describes the binary that connection is
    /// served by as closely as the client can know.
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
        let seen = self.hello().await?;
        let stale = seen.may_be_stale();
        let hello = self.revalidate(seen, Method::LockSession, stale).await?;
        hello.check(&self.node, Method::LockSession)?;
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
                hello,
            })
        })
        .await
    }

    /// The helper's `meta.hello` and its incompatibilities with this client,
    /// cached per pooled session (§4.6) — every client of the same session
    /// shares it, and a reconnected session fetches anew. The cache is
    /// replaced by every [`policy`](Self::policy) and by the re-fetch before
    /// a refusal ([`HelloCell`]); this returns the cached hello as it is.
    /// An incompatibility is logged as a warning when a hello that differs
    /// from the cached one is stored; a build-version difference alone is
    /// logged at debug. The ops a schema mismatch refuses are refused by
    /// [`call`](Self::call) and its siblings, never by this.
    ///
    /// # Errors
    ///
    /// As [`call`](Self::call).
    pub async fn hello(&self) -> Result<Arc<HelloInfo>, HlError> {
        let cell = self.transport.hello_cache().await?;
        if let Some(info) = cell.get() {
            return Ok(info);
        }
        let _fetching = cell.fetching.lock().await;
        if let Some(info) = cell.get() {
            return Ok(info);
        }
        self.fetch_hello(&cell).await
    }

    /// Fetch `meta.hello` from the helper now and make it the session's
    /// cached hello, however fresh the cached one is. For a caller that waits
    /// for the helper to change (an update replacing its binary), where
    /// [`hello`](Self::hello) would keep answering the cached one.
    ///
    /// # Errors
    ///
    /// As [`call`](Self::call).
    pub async fn fresh_hello(&self) -> Result<Arc<HelloInfo>, HlError> {
        let cell = self.transport.hello_cache().await?;
        let _fetching = cell.fetching.lock().await;
        self.fetch_hello(&cell).await
    }

    /// Fetch `meta.hello` and store it in `cell`.
    async fn fetch_hello(&self, cell: &HelloCell) -> Result<Arc<HelloInfo>, HlError> {
        let hello = self.call_unchecked::<MetaHello>(&NoParams {}).await?;
        Ok(self.store_hello(cell, hello))
    }

    /// Store `hello`'s [`HelloInfo`] in `cell`, replacing the cached one;
    /// its incompatibilities are logged when it differs from that one.
    fn store_hello(&self, cell: &HelloCell, hello: HelloResult) -> Arc<HelloInfo> {
        let info = Arc::new(HelloInfo::new(hello));
        if cell.get().is_none_or(|old| *old != *info) {
            for s in &info.skew {
                tracing::warn!(node = %self.node, "hlctrl-priv incompatibility: {s}");
            }
            if info.hello.helper_version != BUILD_VERSION {
                tracing::debug!(
                    node = %self.node,
                    helper = %info.hello.helper_version,
                    client = BUILD_VERSION,
                    "hlctrl-priv build differs from this client"
                );
            }
        }
        cell.set(info.clone());
        info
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
        let current = self.fresh_policy_digest().await?;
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

    /// The digest of the policy the helper loads now: `meta.hello`'s
    /// `policy_digest`, fetched fresh (it replaces the cached hello as
    /// [`policy`](Self::policy) does). The same `sha256:<hex of the file
    /// bytes>` that `meta.policy_get` reports, read without that op, so it is
    /// answered by a helper whose policy does not load: such a helper serves
    /// only `meta.hello` and `policy.sync`, and reports `""`.
    ///
    /// # Errors
    ///
    /// As [`call`](Self::call).
    pub async fn policy_digest(&self) -> Result<String, HlError> {
        self.fresh_policy_digest().await
    }

    /// Fetch `meta.hello`, make it the session's cached hello, and return its
    /// `policy_digest`.
    ///
    /// The hello just fetched replaces the session's cached one, so the
    /// schema check of the calls that follow uses the helper as it is now.
    /// An unchanged hello is left as cached: nothing to recompute, and its
    /// fetch time keeps rate-limiting re-fetches.
    async fn fresh_policy_digest(&self) -> Result<String, HlError> {
        let hello = self.call_unchecked::<MetaHello>(&NoParams {}).await?;
        let digest = hello.policy_digest.clone();
        let hellos = self.transport.hello_cache().await?;
        if hellos.get().is_none_or(|old| old.hello != hello) {
            self.store_hello(&hellos, hello);
        }
        Ok(digest)
    }

    /// `policy.sync`: the helper brings its clone of the state repo up to date and
    /// validates the node policy it now holds. Returns the digest of that
    /// policy and forgets the policy cached for this node, so the next
    /// operation runs on the new one.
    ///
    /// Needs no policy fetch first: a helper whose policy does not load still
    /// serves `policy.sync`, and its `meta.hello` refuses nothing this call
    /// needs (the op is checked against the digests it reports).
    ///
    /// # Errors
    ///
    /// As [`call`](Self::call): the helper's `validation_failed` (the synced
    /// policy is refused), `unavailable` (no clone, credentials or
    /// git), `denied`, `conflict` and `command_failed` as
    /// [`map_helper_error`] maps them; a lost transport as `unreachable`.
    pub async fn sync_policy(&self) -> Result<String, HlError> {
        let result = self.call::<PolicySync>(&NoParams {}).await?;
        self.transport.policy_cache().await?.clear();
        Ok(result.digest)
    }

    /// `helper.update`: install release `version` of the helper (Debian:
    /// returns once the binary is swapped) or start the node's upgrade unit
    /// (NixOS: returns `started`; the caller polls
    /// [`update_status`](Self::update_status) and
    /// [`fresh_hello`](Self::fresh_hello)).
    ///
    /// # Errors
    ///
    /// As [`call`](Self::call): `unavailable` (the node's policy has no
    /// update section, or no upgrade unit), `validation_failed`, `locked`,
    /// `conflict` and `command_failed` as [`map_helper_error`] maps them.
    pub async fn update(&self, version: &HelperVersion) -> Result<HelperUpdateResult, HlError> {
        self.call::<HelperUpdate>(&HelperUpdateParams {
            version: version.clone(),
        })
        .await
    }

    /// `helper.update_status`: whether an update is in progress on the node.
    ///
    /// # Errors
    ///
    /// As [`call`](Self::call).
    pub async fn update_status(&self) -> Result<HelperUpdateStatusResult, HlError> {
        self.call::<HelperUpdateStatus>(&NoParams {}).await
    }

    /// `compose.baseline_add`: add `items` to `project`'s baseline record on
    /// the node, so the runs that follow treat them as established (what the
    /// server sends after the owner approved them). Admin only: the helper
    /// refuses a tenant `role`.
    ///
    /// # Errors
    ///
    /// As [`call`](Self::call): `denied` (rule `admin_only`) for a tenant,
    /// `schema` for an empty, oversized or malformed item list, `not_found`
    /// for an unknown project or service, `validation_failed` when the
    /// project does not render, `locked`, `conflict` (reason `changed`) when
    /// `expect` is not the plan the helper now computes.
    pub async fn compose_baseline_add(
        &self,
        project: &ProjectName,
        role: &Role,
        items: Vec<BaselineAddItem>,
        dry_run: bool,
        expect: Option<&str>,
    ) -> Result<BaselineAddResult, HlError> {
        self.call::<ComposeBaselineAdd>(&BaselineAddParams {
            project: project.clone(),
            role: role.clone(),
            items,
            dry_run,
            expect: expect.map(str::to_string),
        })
        .await
    }

    /// `compose.baseline_set`: make `service`'s rendered definition its
    /// ceiling in `project`'s baseline record on the node, replacing the
    /// service's entry. Admin only: the helper refuses a tenant `role`.
    ///
    /// # Errors
    ///
    /// As [`call`](Self::call): `denied` (rule `admin_only`) for a tenant,
    /// `not_found` for an unknown project or service, `validation_failed`
    /// when the project does not render, `locked`, `conflict` (reason
    /// `changed`) when `expect` is not the plan the helper now computes.
    pub async fn compose_baseline_set(
        &self,
        project: &ProjectName,
        role: &Role,
        service: &ServiceName,
        dry_run: bool,
        expect: Option<&str>,
    ) -> Result<BaselineChangeResult, HlError> {
        self.call::<ComposeBaselineSet>(&BaselineSetParams {
            project: project.clone(),
            role: role.clone(),
            service: service.clone(),
            dry_run,
            expect: expect.map(str::to_string),
        })
        .await
    }

    /// `compose.baseline_remove`: drop `item` from `service`'s entry (`None`:
    /// the project items) of `project`'s baseline record on the node. Admin
    /// only: the helper refuses a tenant `role`.
    ///
    /// # Errors
    ///
    /// As [`call`](Self::call): `denied` (rule `admin_only`) for a tenant,
    /// `schema` for a malformed item or one that does not fit its scope,
    /// `not_found` when the record does not hold exactly that item, `locked`,
    /// `conflict` (reason `changed`) when `expect` is not the plan the helper
    /// now computes.
    pub async fn compose_baseline_remove(
        &self,
        project: &ProjectName,
        role: &Role,
        service: Option<&ServiceName>,
        item: Item,
        dry_run: bool,
        expect: Option<&str>,
    ) -> Result<BaselineChangeResult, HlError> {
        self.call::<ComposeBaselineRemove>(&BaselineRemoveParams {
            project: project.clone(),
            role: role.clone(),
            service: service.cloned(),
            item,
            dry_run,
            expect: expect.map(str::to_string),
        })
        .await
    }

    /// `compose.baseline_forget`: delete the whole baseline record of
    /// `project`, which no longer exists, on the node. Admin only: the helper
    /// refuses a tenant `role`. `dir` is the lock unit (top-level directory
    /// name) the project lived in, when a teardown just destroyed it; `None`
    /// is an orphan record, for which the helper proves the project absent
    /// first.
    ///
    /// # Errors
    ///
    /// As [`call`](Self::call): `denied` (rule `admin_only`) for a tenant,
    /// `conflict` (reason `project_exists`) when `dir` is `None` and the
    /// project still exists, `locked`, `unsupported_operation` from a helper
    /// that predates the op.
    pub async fn compose_baseline_forget(
        &self,
        project: &ProjectName,
        role: &Role,
        dir: Option<&LockName>,
    ) -> Result<BaselineForgetResult, HlError> {
        self.call::<ComposeBaselineForget>(&BaselineForgetParams {
            project: project.clone(),
            role: role.clone(),
            dir: dir.cloned(),
        })
        .await
    }
}

/// The project-lifecycle reads and writes (`docker.networks`,
/// `docker.volumes`, `docker.container_labels`, ...): one typed method per
/// op, each a plain [`call`](PrivClient::call).
impl PrivClient {
    /// `docker.networks`: every network of the node with its members. The
    /// admin's; the helper refuses a tenant `role` (`tenant_scope`).
    ///
    /// # Errors
    ///
    /// As [`call`](Self::call).
    pub async fn docker_networks(
        &self,
        role: &Role,
    ) -> Result<proto::docker_ops::NetworksResult, HlError> {
        self.call::<proto::docker_ops::DockerNetworks>(&proto::docker_ops::RoleParams {
            role: role.clone(),
        })
        .await
    }

    /// `docker.volumes`: the volumes compose created for `project`.
    ///
    /// # Errors
    ///
    /// As [`call`](Self::call): `denied` (`tenant_scope`) for a tenant
    /// outside `project`.
    pub async fn docker_volumes(
        &self,
        project: &ProjectName,
        role: &Role,
    ) -> Result<proto::docker_ops::VolumesResult, HlError> {
        self.call::<proto::docker_ops::DockerVolumes>(&proto::docker_ops::VolumesParams {
            project: project.clone(),
            role: role.clone(),
        })
        .await
    }

    /// `docker.container_labels`: the values of `keys` on each container
    /// (running only unless `include_stopped`), of `project` alone when
    /// given. A tenant must name a project of its own.
    ///
    /// # Errors
    ///
    /// As [`call`](Self::call): `denied` (`tenant_scope`).
    pub async fn docker_container_labels(
        &self,
        keys: proto::docker_ops::LabelKeys,
        project: Option<&ProjectName>,
        include_stopped: bool,
        role: &Role,
    ) -> Result<proto::docker_ops::ContainerLabelsResult, HlError> {
        self.call::<proto::docker_ops::DockerContainerLabels>(
            &proto::docker_ops::ContainerLabelsParams {
                keys,
                project: project.cloned(),
                include_stopped,
                role: role.clone(),
            },
        )
        .await
    }

    /// `zfs.rename_keys`: the keys a `zfs.rename` of `from` to `to` needs its
    /// session to hold, as the helper computes them now: every key
    /// `zfs.destroy_keys` gives `from`, plus `to`'s names and the project its
    /// new mountpoint lies in. Open the session ([`session`](Self::session))
    /// on exactly these, then call [`PrivSession::zfs_rename`].
    ///
    /// # Errors
    ///
    /// As [`call`](Self::call): `denied` (`admin_only` for a tenant,
    /// `pool_root`, `allow_datasets`, `block_datasets`, a floor rule),
    /// `not_found`, `conflict` (`exists`, `mountpoint_not_empty`),
    /// `invalid_input` (another pool, a name above or beneath the other).
    pub async fn zfs_rename_keys(
        &self,
        from: &proto::zfs_ops::Dataset,
        to: &proto::zfs_ops::Dataset,
        role: &Role,
    ) -> Result<Vec<LockKey>, HlError> {
        Ok(self
            .call::<proto::zfs_ops::ZfsRenameKeys>(&proto::zfs_ops::ZfsRenameParams {
                from: from.clone(),
                to: to.clone(),
                role: role.clone(),
            })
            .await?
            .keys)
    }

    /// `host.ref_scan`: the lines of the node's own configuration (the
    /// compiled-in places `scopes` name) that name one of `needles`. The
    /// admin's; the helper refuses a tenant `role` (`admin_only`).
    ///
    /// # Errors
    ///
    /// As [`call`](Self::call).
    pub async fn host_ref_scan(
        &self,
        needles: proto::host_ops::Needles,
        scopes: proto::host_ops::Scopes,
        role: &Role,
    ) -> Result<proto::host_ops::RefScanResult, HlError> {
        self.call::<proto::host_ops::HostRefScan>(&proto::host_ops::RefScanParams {
            needles,
            scopes,
            role: role.clone(),
        })
        .await
    }

    /// `compose.drift`: whether each container of `project` was created
    /// from the config its current files render.
    ///
    /// # Errors
    ///
    /// As [`call`](Self::call): `denied` (`tenant_scope`) for a tenant
    /// outside `project`; `validation_failed` when compose refuses the
    /// project.
    pub async fn compose_drift(
        &self,
        project: &ProjectName,
        role: &Role,
    ) -> Result<proto::docker_ops::DriftResult, HlError> {
        self.call::<proto::docker_ops::ComposeDrift>(&proto::docker_ops::DriftParams {
            project: project.clone(),
            role: role.clone(),
        })
        .await
    }

    /// `secret.dir_ensure`: create `project`'s `secrets/` directory (0700,
    /// the project directory's owner and group) when it is missing.
    ///
    /// # Errors
    ///
    /// As [`call`](Self::call): `denied` (`tenant_scope`, a floor or path
    /// rule), `not_found` for an unknown project, `conflict` (`kind`) when
    /// `secrets` is not a directory, `locked`.
    pub async fn secret_dir_ensure(
        &self,
        project: &ProjectName,
        role: &Role,
    ) -> Result<proto::fs_ops::SecretDirEnsureResult, HlError> {
        self.call::<proto::fs_ops::SecretDirEnsure>(&proto::fs_ops::SecretDirEnsureParams {
            project: project.clone(),
            role: role.clone(),
        })
        .await
    }

    /// `docker.network_remove`: remove network `name` once nothing is
    /// attached; with `expect_project`, only when its compose project label
    /// names that project. A tenant only a network one of its projects
    /// labels.
    ///
    /// # Errors
    ///
    /// As [`call`](Self::call): `not_found`; `denied` (`builtin_network`,
    /// `tenant_scope`); `conflict` (reason `in_use` with `containers`,
    /// `project_mismatch`, `changed`); `locked`.
    pub async fn docker_network_remove(
        &self,
        name: &proto::role::NetworkName,
        expect_project: Option<&ProjectName>,
        role: &Role,
    ) -> Result<proto::docker_ops::NetworkRemoveResult, HlError> {
        self.call::<proto::docker_ops::DockerNetworkRemove>(
            &proto::docker_ops::NetworkRemoveParams {
                name: name.clone(),
                expect_project: expect_project.cloned(),
                role: role.clone(),
            },
        )
        .await
    }

    /// `docker.volume_ls`: every volume of the node with its compose labels,
    /// the containers that mount it and whether none does. With
    /// `include_size`, also each size docker reports.
    ///
    /// # Errors
    ///
    /// As [`call`](Self::call); `denied` (`tenant_scope`) for a tenant.
    pub async fn docker_volume_ls(
        &self,
        include_size: bool,
        role: &Role,
    ) -> Result<proto::docker_ops::VolumeLsResult, HlError> {
        self.call::<proto::docker_ops::DockerVolumeLs>(&proto::docker_ops::VolumeLsParams {
            include_size,
            role: role.clone(),
        })
        .await
    }

    /// `docker.volume_remove`: remove volume `name` once no container,
    /// running or stopped, mounts it; with `expect_project`, only when its
    /// compose project label names that project. A tenant only a volume one
    /// of its projects labels. Irreversible.
    ///
    /// # Errors
    ///
    /// As [`call`](Self::call): `not_found`; `denied` (`tenant_scope`);
    /// `conflict` (reason `in_use` with `containers` and `running`,
    /// `project_mismatch`, `changed`); `locked`.
    pub async fn docker_volume_remove(
        &self,
        name: &proto::role::VolumeName,
        expect_project: Option<&ProjectName>,
        role: &Role,
    ) -> Result<proto::docker_ops::VolumeRemoveResult, HlError> {
        self.call::<proto::docker_ops::DockerVolumeRemove>(&proto::docker_ops::VolumeRemoveParams {
            name: name.clone(),
            expect_project: expect_project.cloned(),
            role: role.clone(),
        })
        .await
    }

    /// `docker.container_remove`: remove one container the helper resolves
    /// itself, and only when it turns out to be what `kind` says: an orphan
    /// (its service is gone from the project's rendered config) or a finished
    /// job (a compose one-off). `container` is a lookup key: the helper
    /// resolves it against `docker ps -a` and only the full id it found
    /// reaches docker. `stop` removes a running container, stopping it first;
    /// without it a running container is a `conflict`. The container's volumes
    /// are never removed.
    ///
    /// # Errors
    ///
    /// As [`call`](Self::call): `not_found` (no such container); `denied`
    /// (`tenant_scope`); `conflict` (reason `not_orphan`, `not_a_job`,
    /// `running`, `changed`); `locked`.
    pub async fn docker_container_remove(
        &self,
        container: &proto::docker_ops::ContainerRef,
        kind: proto::docker_ops::ContainerRemoveKind,
        stop: bool,
        role: &Role,
    ) -> Result<proto::docker_ops::ContainerRemoveResult, HlError> {
        self.call::<proto::docker_ops::DockerContainerRemove>(
            &proto::docker_ops::ContainerRemoveParams {
                container: container.clone(),
                kind,
                stop,
                role: role.clone(),
            },
        )
        .await
    }

    /// `docker.copy_in`: one file into a running container, carried as the
    /// call's input stream rather than in its params.
    ///
    /// `params` must declare `bytes` exactly — the same `size` and `sha256`
    /// the helper checks the stream against — because the op declares its
    /// stream in its params and the helper refuses a stream that is not what
    /// it declares (`conflict`, reason `checksum_mismatch`) before docker
    /// runs. `bytes` are never in the params, an error or a log line.
    ///
    /// # Errors
    ///
    /// As [`call_streaming`](Self::call_streaming): `not_found` (no such
    /// container); `denied` (`tenant_scope`, `exec_into_privileged`);
    /// `conflict` (reason `not_running`, `exists`, `not_a_file`, `changed`,
    /// `checksum_mismatch`); `invalid_input` (a path or basename the
    /// helper's grammar refuses); `schema` (a `size` past the op's stream
    /// limit); `locked`.
    pub async fn docker_copy_in(
        &self,
        params: &proto::docker_ops::CopyInParams,
        bytes: &[u8],
    ) -> Result<proto::docker_ops::CopyInResult, HlError> {
        let mut input = bytes;
        self.call_streaming::<proto::docker_ops::DockerCopyIn>(
            params,
            Some(&mut input),
            &mut StreamBuffers::default(),
        )
        .await
    }

    /// `compose.job_start`: start one argv in a new, detached container of
    /// one compose service and leave it (`docker compose run -d`), so a
    /// long-running job outlives the call that started it. The reply names the
    /// job; its output is not this call's.
    ///
    /// The project and the service are lookup keys this codebase resolved
    /// itself, never a caller's string, and the container's name is the
    /// helper's own (`<project>-<service>-job-<16 hex>`).
    ///
    /// # Errors
    ///
    /// As [`call`](Self::call): `not_found` (no such project, or no such
    /// service in the project's render); `denied` (`tenant_scope`,
    /// `exec_into_privileged`); `conflict` (reason `too_many_jobs`, the
    /// project's job containers at the cap); `invalid_input` (an argv element
    /// the helper's grammar refuses); `locked`; `validation_failed` (compose
    /// refused to render the project); `command_failed` (compose could not
    /// start the container).
    pub async fn compose_job_start(
        &self,
        params: &proto::docker_ops::ComposeJobStartParams,
    ) -> Result<proto::docker_ops::JobStartResult, HlError> {
        self.call::<proto::docker_ops::ComposeJobStart>(params)
            .await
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
    /// The hello every call inside the session is checked against: the one
    /// current when it opened (§4.6). The session's connection is served by
    /// the helper process started for it, so a hello fetched later may
    /// describe a binary the session never reaches; it is never replaced.
    hello: Arc<HelloInfo>,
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
    /// As [`PrivClient::call`], except that an op is refused against the
    /// hello the session opened with, never a re-fetched one; the refusal
    /// leaves the session usable. After a transport or protocol failure the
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
        // Checked against the session's own hello only: no re-fetch, which
        // would open a second channel and could describe another binary.
        self.hello.check(&self.node, O::METHOD)?;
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

impl PrivSession {
    /// `zfs.rename`: rename `from` (and its tree) to `to`, in this session,
    /// which must hold the keys [`PrivClient::zfs_rename_keys`] gave.
    ///
    /// # Errors
    ///
    /// As [`call`](Self::call): `lock_violation` (`not_held`) for a session
    /// without the keys, `conflict` (`held` when a process outside the
    /// host's mount namespace holds the tree, `changed`, `exists`), and
    /// [`PrivClient::zfs_rename_keys`]'s refusals.
    pub async fn zfs_rename(
        &mut self,
        from: &proto::zfs_ops::Dataset,
        to: &proto::zfs_ops::Dataset,
        role: &Role,
    ) -> Result<proto::zfs_ops::ZfsRenameResult, HlError> {
        self.call::<proto::zfs_ops::ZfsRename>(&proto::zfs_ops::ZfsRenameParams {
            from: from.clone(),
            to: to.clone(),
            role: role.clone(),
        })
        .await
    }
}

/// Something a sequence of helper calls can be sent through: a
/// [`PrivSession`] (every call on its one connection, under its locks) or a
/// [`WriteConn`].
pub trait HelperCall: Send {
    /// One call; as [`PrivClient::call`].
    fn call<O: Op>(
        &mut self,
        params: &O::Params,
    ) -> impl std::future::Future<Output = Result<O::Result, HlError>> + Send;

    /// One streaming call; as [`PrivClient::call_streaming`].
    fn call_streaming<O: Op>(
        &mut self,
        params: &O::Params,
        input: Option<StreamInput<'_>>,
        sink: &mut dyn StreamSink,
    ) -> impl std::future::Future<Output = Result<O::Result, HlError>> + Send;
}

impl HelperCall for PrivSession {
    fn call<O: Op>(
        &mut self,
        params: &O::Params,
    ) -> impl std::future::Future<Output = Result<O::Result, HlError>> + Send {
        PrivSession::call::<O>(self, params)
    }

    fn call_streaming<O: Op>(
        &mut self,
        params: &O::Params,
        input: Option<StreamInput<'_>>,
        sink: &mut dyn StreamSink,
    ) -> impl std::future::Future<Output = Result<O::Result, HlError>> + Send {
        PrivSession::call_streaming::<O>(self, params, input, sink)
    }
}

/// Where a file mutation's calls go. A path the helper locks (one under a
/// projects root's project directory, §9.3) is changed inside a
/// [`PrivSession`] holding that lock; a path no lock covers (anywhere in a
/// root that holds no projects) has no key a session could hold, so each
/// call is its own connection, as the helper serves a call outside a
/// session.
pub enum WriteConn {
    Session(Box<PrivSession>),
    Calls(PrivClient),
}

impl WriteConn {
    /// A session holding `keys`, or per-call connections when there are
    /// none.
    ///
    /// # Errors
    ///
    /// As [`PrivClient::session`].
    pub async fn open(
        client: PrivClient,
        keys: Vec<LockKey>,
        wait_ms: u32,
        holder: Holder,
    ) -> Result<Self, HlError> {
        if keys.is_empty() {
            return Ok(Self::Calls(client));
        }
        Ok(Self::Session(Box::new(
            client.session(keys, wait_ms, holder).await?,
        )))
    }
}

impl HelperCall for WriteConn {
    async fn call<O: Op>(&mut self, params: &O::Params) -> Result<O::Result, HlError> {
        match self {
            Self::Session(s) => s.call::<O>(params).await,
            Self::Calls(c) => c.call::<O>(params).await,
        }
    }

    async fn call_streaming<O: Op>(
        &mut self,
        params: &O::Params,
        input: Option<StreamInput<'_>>,
        sink: &mut dyn StreamSink,
    ) -> Result<O::Result, HlError> {
        match self {
            Self::Session(s) => s.call_streaming::<O>(params, input, sink).await,
            Self::Calls(c) => c.call_streaming::<O>(params, input, sink).await,
        }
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
