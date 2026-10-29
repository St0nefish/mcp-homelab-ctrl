//! The helper's connection loop (§3.4, §3.5, §4).
//!
//! One process serves one connection: systemd's `Accept=yes` socket hands it
//! over as fd 0 (`StandardInput=socket`) and fd 1 (`StandardOutput=socket`).
//! [`Server::serve`] takes the two halves as [`UnixStream`]s, so tests drive
//! the same loop over a `UnixStream::pair()`.
//!
//! # Seams for later segments
//!
//! - [`PolicySource`] / [`PeerPolicy`] — S2 loads and validates
//!   `/etc/hlctrl/policy.yaml` (§5) behind these. The bin uses
//!   [`UnimplementedPolicySource`] until then, which fails closed.
//! - [`HostFacts`] — the platform and the feature set `meta.hello` reports.
//!   [`ProbedHost`] detects the platform and reports the features of the
//!   programs `exec` resolved (§4.6, §6.5).
//! - [`Dispatcher`] — every op other than `meta.hello` is registered here;
//!   an unregistered catalogue method answers `unsupported_operation`.
//! - [`SessionOpener`] / [`SessionGuard`] — S3's `lock.session`. Without an
//!   opener, `lock.session` is unsupported. With one, a successful open turns
//!   the connection into a session (§4.2), and every later handler sees the
//!   guard through [`CallContext::session`].

use std::any::Any;
use std::collections::BTreeMap;
use std::io::Write as _;
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Map, Value};

use crate::exec::Programs;
use crate::proto::digest::{OpDigest, op_digest};
use crate::proto::error::{ErrorKind, HelperError};
use crate::proto::frame::{FrameError, FrameReadError, FrameReader, limits};
use crate::proto::method::Method;
use crate::proto::ops::{
    Features, HelloResult, LockSessionParams, LockSessionResult, NoParams, Op, Platform,
    parse_params, result_value,
};
use crate::proto::stream::{
    STREAM_ERR, STREAM_IN, STREAM_OUT, StreamAccumulator, StreamEvent, StreamIn,
    data_notifications, decode_stream_event,
};
use crate::proto::version::{BUILD_VERSION, PROTOCOL_RANGE};
use crate::proto::wire::{ClientMessage, Request, RequestId, Response, decode_client_message};

// ---------------------------------------------------------------------------
// Peer credentials (§3.4)
// ---------------------------------------------------------------------------

/// The connecting process's credentials, from `SO_PEERCRED`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCred {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

/// `getsockopt(SO_PEERCRED)` on `sock`.
///
/// # Errors
///
/// The syscall's error, e.g. `ENOTSOCK` when `sock` is not a socket.
pub fn peer_cred(sock: impl AsFd) -> std::io::Result<PeerCred> {
    let c = rustix::net::sockopt::socket_peercred(sock)?;
    Ok(PeerCred {
        pid: c.pid.as_raw_nonzero().get(),
        uid: c.uid.as_raw(),
        gid: c.gid.as_raw(),
    })
}

// ---------------------------------------------------------------------------
// Policy seam (S2)
// ---------------------------------------------------------------------------

/// The parts of the node policy the connection loop needs.
pub trait PeerPolicy: Send + Sync {
    /// The `hlctrl` account's uid: the only non-root peer accepted.
    fn peer_uid(&self) -> u32;
    /// `sha256:<hex of the policy file bytes>`.
    fn digest(&self) -> &str;
}

/// Loads the policy once per process (§3.5). S2 implements the real loader.
pub trait PolicySource: Send + Sync {
    /// # Errors
    ///
    /// Any reason to refuse to serve (§5.4).
    fn load(&self) -> Result<Box<dyn PeerPolicy>, PolicyLoadError>;
}

/// Why the helper refuses to serve. Logged, never sent: the peer gets
/// `internal` with `data.reason = "policy"` (§5.4).
#[derive(Debug, thiserror::Error)]
pub enum PolicyLoadError {
    #[error("policy loading is not implemented in this build")]
    NotImplemented,
    #[error(transparent)]
    Invalid(Box<dyn std::error::Error + Send + Sync>),
}

/// The bin's policy source until S2: refuses every connection.
pub struct UnimplementedPolicySource;

impl PolicySource for UnimplementedPolicySource {
    fn load(&self) -> Result<Box<dyn PeerPolicy>, PolicyLoadError> {
        Err(PolicyLoadError::NotImplemented)
    }
}

/// A fixed policy, for tests and for embedding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticPolicy {
    pub peer_uid: u32,
    pub digest: String,
}

impl PeerPolicy for StaticPolicy {
    fn peer_uid(&self) -> u32 {
        self.peer_uid
    }
    fn digest(&self) -> &str {
        &self.digest
    }
}

impl PolicySource for StaticPolicy {
    fn load(&self) -> Result<Box<dyn PeerPolicy>, PolicyLoadError> {
        Ok(Box::new(self.clone()))
    }
}

// ---------------------------------------------------------------------------
// Host facts seam
// ---------------------------------------------------------------------------

/// What `meta.hello` reports about the node.
pub trait HostFacts: Send + Sync {
    fn platform(&self) -> Platform;
    fn features(&self) -> Features;
}

/// Facts read from the running node: the platform, and the features its
/// resolved programs (§6.5) support.
pub struct ProbedHost {
    programs: Arc<Programs>,
}

impl ProbedHost {
    /// Detect the platform and resolve every program, once per process.
    pub fn probe() -> Self {
        Self::new(Arc::new(Programs::probe(crate::exec::detect_platform())))
    }

    pub fn new(programs: Arc<Programs>) -> Self {
        Self { programs }
    }

    /// The resolved programs, for the ops that run them.
    pub fn programs(&self) -> &Arc<Programs> {
        &self.programs
    }
}

impl HostFacts for ProbedHost {
    fn platform(&self) -> Platform {
        self.programs.platform()
    }

    fn features(&self) -> Features {
        Features {
            nfsd_unlock: crate::zfs::nfsd::unlock_available(),
            ..self.programs.features()
        }
    }
}

/// Fixed host facts, for tests.
#[derive(Debug, Clone, Copy)]
pub struct StaticHost {
    pub platform: Platform,
    pub features: Features,
}

impl HostFacts for StaticHost {
    fn platform(&self) -> Platform {
        self.platform
    }
    fn features(&self) -> Features {
        self.features
    }
}

// ---------------------------------------------------------------------------
// Call log (§3.5)
// ---------------------------------------------------------------------------

/// One call, as logged. Never content, secret values or env values.
#[derive(Debug, Clone)]
pub struct CallRecord<'a> {
    pub peer_uid: u32,
    /// The method as sent; may be a string outside the catalogue.
    pub op: &'a str,
    /// The error code, or 0 for success.
    pub code: i32,
    pub duration: Duration,
}
/// Write one line to stderr, which the unit routes to the journal. A failed
/// write is dropped: there is nowhere else to report it.
fn log_line(args: std::fmt::Arguments<'_>) {
    let _ = writeln!(std::io::stderr().lock(), "hlctrl-priv: {args}");
}

/// The most a refused connection's unread input is drained by (one request
/// line plus one client line after it).
pub const REFUSAL_DRAIN_BYTES: usize = limits::REQUEST_LINE + limits::CLIENT_LINE;
/// The longest a refused connection's unread input is drained for.
pub const REFUSAL_DRAIN_TIME: Duration = Duration::from_secs(2);

/// Read and discard from `sock` until EOF, a read error, `max` bytes, or
/// `time` from now, whichever comes first.
fn drain(sock: &UnixStream, max: usize, time: Duration) {
    use std::io::Read as _;
    let end = Instant::now() + time;
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0usize;
    while total < max {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() || sock.set_read_timeout(Some(left)).is_err() {
            return;
        }
        match (&*sock).read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => total += n,
        }
    }
}

/// Where call records go.
pub trait CallLog: Send + Sync {
    fn record(&self, rec: &CallRecord<'_>);
}

/// Logs to stderr, which the unit routes to the journal.
pub struct StderrLog;

impl CallLog for StderrLog {
    fn record(&self, rec: &CallRecord<'_>) {
        // A caller-chosen method name is bounded and escaped before it is
        // logged.
        let op: String = rec.op.chars().take(64).collect();
        log_line(format_args!(
            "peer_uid={} op={op:?} code={} duration_ms={}",
            rec.peer_uid,
            rec.code,
            rec.duration.as_millis()
        ));
    }
}

/// Discards records.
pub struct NoLog;

impl CallLog for NoLog {
    fn record(&self, _rec: &CallRecord<'_>) {}
}

// ---------------------------------------------------------------------------
// Connection
// ---------------------------------------------------------------------------

struct Conn {
    reader: FrameReader<UnixStream>,
    writer: UnixStream,
    /// How long to wait for the first byte of a request.
    idle: Duration,
    /// [`limits::REQUEST_DEADLINE`], unless a test shortened it.
    deadline: Duration,
    /// The peer is gone (EOF, `EPIPE`, a read failure, a stalled write):
    /// nothing more can be sent, and the process should finish and exit.
    peer_gone: bool,
    /// The stream position is no longer trustworthy (an input stream was
    /// abandoned part-way, or a line arrived out of turn): close after the
    /// current response.
    close_after: bool,
}

fn timed_out() -> FrameReadError {
    FrameReadError::Io(std::io::Error::from(std::io::ErrorKind::TimedOut))
}

impl Conn {
    fn send(&mut self, line: &[u8]) {
        if self.peer_gone {
            return;
        }
        // A write that stalls past `WRITE_STALL` (the socket's write timeout)
        // fails here like any other write error.
        if self
            .writer
            .write_all(line)
            .and_then(|()| self.writer.flush())
            .is_err()
        {
            self.peer_gone = true;
        }
    }

    /// Answer a request that the connection survives unless the error itself
    /// closes it ([`HelperError::connection_closed`]) or `close_after` is
    /// set. Returns whether the helper closes after this response; a closing
    /// error is marked so the client applies the same rule.
    fn respond(&mut self, id: Option<RequestId>, outcome: Result<Value, HelperError>) -> bool {
        self.respond_inner(id, outcome, false)
    }

    /// Answer, then close: any error is marked as the last message.
    fn respond_last(&mut self, id: Option<RequestId>, outcome: Result<Value, HelperError>) {
        self.respond_inner(id, outcome, true);
    }

    /// Refuse the connection before its request is read (§3.4, §5.4): send
    /// `error`, end the write side, then take in and discard what the peer
    /// already sent, up to [`REFUSAL_DRAIN_BYTES`] and [`REFUSAL_DRAIN_TIME`],
    /// until it closes.
    ///
    /// A client writes its request before it reads, so its bytes are usually
    /// waiting unread here. Closing a unix socket with unread input makes the
    /// peer's next read fail with `ECONNRESET`, which loses the queued
    /// response: the client would see a reset (`helper_unavailable`), never
    /// the typed refusal. The drained bytes are never parsed.
    fn refuse_unread(&mut self, error: HelperError) {
        self.respond_last(None, Err(error));
        if self.peer_gone {
            return;
        }
        let _ = self.writer.flush();
        let sock = self.reader.get_ref();
        // The read side stays open: the peer sees EOF after the response and
        // closes, which ends the drain.
        let _ = sock.shutdown(std::net::Shutdown::Write);
        drain(sock, REFUSAL_DRAIN_BYTES, REFUSAL_DRAIN_TIME);
    }

    fn respond_inner(
        &mut self,
        id: Option<RequestId>,
        mut outcome: Result<Value, HelperError>,
        last: bool,
    ) -> bool {
        let mut closes = last || self.close_after;
        if let Err(e) = outcome {
            closes |= e.connection_closed();
            outcome = Err(if closes { e.closing() } else { e });
        }
        let mut line = Response { id, outcome }.to_line();
        let content = line.len() - 1;
        if content > limits::RESPONSE_LINE {
            line = Response {
                id,
                outcome: Err(HelperError::limit_exceeded(
                    "response_line",
                    limits::RESPONSE_LINE as u64,
                    content as u64,
                )),
            }
            .to_line();
        }
        self.send(&line);
        closes
    }

    /// Whether the client has sent bytes the helper has not read yet.
    ///
    /// Callers check this just before responding. A line the client sends in
    /// the window between this check and the response is not seen as early:
    /// it is read afterwards as the next request (in a session) or refused as
    /// a second call (outside one). That window is benign — it can only miss
    /// a pipelining diagnosis, never pair a response with the wrong request.
    fn has_pending(&self) -> bool {
        if self.reader.has_buffered() {
            return true;
        }
        let mut probe = [0u8; 1];
        matches!(
            rustix::net::recv(
                self.reader.get_ref(),
                &mut probe,
                rustix::net::RecvFlags::PEEK | rustix::net::RecvFlags::DONTWAIT,
            ),
            Ok((n, _)) if n > 0
        )
    }

    /// The next line, within `limit`.
    ///
    /// Until its first byte arrives this waits up to the idle timeout, or
    /// until `deadline` when one is given. Once a byte has arrived, the line
    /// must be complete by `deadline`, or within
    /// [`limits::REQUEST_DEADLINE`] of that byte (§4.4).
    fn read_line(
        &mut self,
        limit: usize,
        deadline: Option<Instant>,
    ) -> Result<Option<Vec<u8>>, FrameReadError> {
        let mut line_deadline = deadline;
        loop {
            if let Some(line) = self.reader.poll_line(limit)? {
                return Ok(Some(line));
            }
            if line_deadline.is_none() && self.reader.has_buffered() {
                line_deadline = Some(Instant::now() + self.deadline);
            }
            let wait = match line_deadline {
                Some(d) => {
                    let left = d.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return Err(timed_out());
                    }
                    left
                }
                None => self.idle,
            };
            // A zero timeout is refused by the kernel interface; `wait` is
            // never zero here.
            let _ = self.reader.get_ref().set_read_timeout(Some(wait));
            if self.reader.fill()? == 0 {
                self.reader.finish()?;
                return Ok(None);
            }
        }
    }
}

/// The input stream declared anywhere in `params` — a member, or a member
/// of a member (`candidate.content`) shaped like [`StreamIn`] on stream 0.
/// Used when the op's own params type is unknown or did not parse, so an
/// unread stream can still be consumed.
fn declared_input_in(params: Option<&Map<String, Value>>) -> Option<StreamIn> {
    let as_stream = |v: &Value| {
        serde_json::from_value::<StreamIn>(v.clone())
            .ok()
            .filter(|s| s.stream == STREAM_IN)
    };
    let params = params?;
    params.values().find_map(|v| {
        as_stream(v).or_else(|| match v {
            Value::Object(inner) => inner.values().find_map(as_stream),
            _ => None,
        })
    })
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// What a handler sees of its call.
pub struct CallContext<'a> {
    id: RequestId,
    method: Method,
    peer: PeerCred,
    policy: &'a dyn PeerPolicy,
    conn: &'a mut Conn,
    session: Option<&'a mut (dyn SessionGuard + 'static)>,
    /// The input stream this call declared, and the most it may total. If
    /// the handler never reads it, the server consumes it afterwards.
    declared_input: Option<(StreamIn, u64)>,
    /// The op's stream-in limit, for [`read_input`](Self::read_input).
    input_max: u64,
    /// The handler called [`read_input`](Self::read_input) or
    /// [`open_live_input`](Self::open_live_input).
    input_consumed: bool,
    /// The live input stream, once opened.
    live: Option<LiveState>,
}

/// One step of a live input stream ([`CallContext::next_live_input`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveInput {
    /// A decoded chunk of this call's stream 0.
    Data(Vec<u8>),
    /// `stream.end` for this call's stream 0.
    End,
    /// No complete line is buffered.
    Pending,
}

/// The state of a live input stream.
#[derive(Debug)]
struct LiveState {
    max: u64,
    total: u64,
    ended: bool,
    /// When the buffered, incomplete line started; it must complete within
    /// the request deadline (§4.4).
    partial_since: Option<Instant>,
}

impl CallContext<'_> {
    pub fn id(&self) -> RequestId {
        self.id
    }

    pub fn method(&self) -> Method {
        self.method
    }

    pub fn peer(&self) -> PeerCred {
        self.peer
    }

    pub fn policy(&self) -> &dyn PeerPolicy {
        self.policy
    }

    /// The session this call runs in, if any (§4.2, §9.4).
    pub fn session(&mut self) -> Option<&mut (dyn SessionGuard + 'static)> {
        match &mut self.session {
            Some(s) => Some(&mut **s),
            None => None,
        }
    }

    /// Read the input stream `declared` in this call's params, holding it to
    /// its declaration and to the op's [`Op::INPUT_MAX`] (§4.3, §4.4). The
    /// stream must reach `stream.end` within [`limits::REQUEST_DEADLINE`].
    /// Nothing irreversible may happen before this returns.
    ///
    /// # Errors
    ///
    /// `limit_exceeded`, `invalid_input` and `schema` per
    /// [`StreamAccumulator`]; `parse_error` for a line or chunk over its
    /// limit; `invalid_request` for anything but this call's stream 0
    /// notifications; `io` when the peer went away or the deadline passed.
    /// Every error except a completed stream's length or digest mismatch
    /// also closes the connection after the response.
    pub fn read_input(&mut self, declared: &StreamIn) -> Result<Vec<u8>, HelperError> {
        self.input_consumed = true;
        let mut ended = false;
        let result = self.read_input_inner(declared, &mut ended);
        if result.is_err() && !ended {
            self.conn.close_after = true;
        }
        result
    }

    fn read_input_inner(
        &mut self,
        declared: &StreamIn,
        ended: &mut bool,
    ) -> Result<Vec<u8>, HelperError> {
        let mut acc = StreamAccumulator::new(declared, self.input_max)?;
        let deadline = Instant::now() + self.conn.deadline;
        loop {
            let line = match self.conn.read_line(limits::CLIENT_LINE, Some(deadline)) {
                Ok(Some(line)) => line,
                Ok(None)
                | Err(
                    FrameReadError::Io(_) | FrameReadError::Frame(FrameError::Truncated { .. }),
                ) => {
                    self.conn.peer_gone = true;
                    return Err(HelperError::new(
                        ErrorKind::Io,
                        "connection closed or stalled during the input stream",
                    ));
                }
                Err(FrameReadError::Frame(e @ FrameError::TooLong { limit })) => {
                    return Err(HelperError::parse_error(e.to_string()).with("limit", limit));
                }
            };
            let note = match decode_client_message(&line) {
                Ok(ClientMessage::Notification(n)) => n,
                Ok(ClientMessage::Request(_)) => {
                    return Err(HelperError::invalid_request(
                        "a request arrived before this call's response",
                    ));
                }
                Err(e) => return Err(e.error),
            };
            let event = decode_stream_event(&note).unwrap_or_else(|| {
                Err(HelperError::invalid_request(format!(
                    "unexpected notification {:?}",
                    note.method
                )))
            })?;
            match event {
                StreamEvent::Data { id, stream, bytes }
                    if id == self.id && stream == declared.stream =>
                {
                    acc.push(&bytes)?;
                }
                StreamEvent::End { id, stream } if id == self.id && stream == declared.stream => {
                    *ended = true;
                    return acc.finish();
                }
                _ => {
                    return Err(HelperError::invalid_request(
                        "stream notification for another call or stream",
                    ));
                }
            }
        }
    }

    /// The third input mode, beside [`read_input`](Self::read_input) (the
    /// whole stream, then the work) and the server's own consumption of an
    /// unread stream: stream 0 read **live**, chunk by chunk, interleaved
    /// with output (`docker.exec`, §4.3, §10.5). Marks the input consumed.
    ///
    /// The stream needs no declaration in the params; it may total at most
    /// `max_total` bytes. The caller polls [`peer_read_fd`](Self::peer_read_fd)
    /// and calls [`next_live_input`](Self::next_live_input). If the response
    /// is sent before `stream.end` arrived, the connection closes after it:
    /// the client may still be sending, so the stream position cannot be
    /// trusted (§4.3).
    pub fn open_live_input(&mut self, max_total: u64) {
        self.input_consumed = true;
        self.live = Some(LiveState {
            max: max_total,
            total: 0,
            ended: false,
            partial_since: None,
        });
    }

    /// Whether the live input reached `stream.end`.
    pub fn live_input_ended(&self) -> bool {
        self.live.as_ref().is_some_and(|l| l.ended)
    }

    /// The connection's read side, for `poll(POLLIN)`.
    pub fn peer_read_fd(&self) -> BorrowedFd<'_> {
        self.conn.reader.get_ref().as_fd()
    }

    /// Whether the client has closed the connection (EOF with nothing
    /// unread). Never blocks. A client that sent bytes the helper has not
    /// read yet has not hung up, as far as this can tell.
    pub fn peer_hung_up(&mut self) -> bool {
        if self.conn.peer_gone {
            return true;
        }
        if self.conn.reader.has_buffered() {
            return false;
        }
        let mut probe = [0u8; 1];
        match rustix::net::recv(
            self.conn.reader.get_ref(),
            &mut probe,
            rustix::net::RecvFlags::PEEK | rustix::net::RecvFlags::DONTWAIT,
        ) {
            Ok((0, _)) => {
                self.conn.peer_gone = true;
                true
            }
            Ok(_) | Err(rustix::io::Errno::AGAIN | rustix::io::Errno::INTR) => false,
            Err(_) => {
                self.conn.peer_gone = true;
                true
            }
        }
    }

    /// The next step of the live input. With `read`, first do one read
    /// from the socket — call it so only after `poll` reported the fd
    /// readable, or it blocks. Then return the next buffered line's event,
    /// or [`LiveInput::Pending`]; call again with `read = false` until
    /// `Pending` to drain every buffered line.
    ///
    /// # Errors
    ///
    /// `io` when the peer closed the connection (it is then gone);
    /// `limit_exceeded` (`stream_in_total`) past `max_total`;
    /// `parse_error` for a line or chunk over its limit, or a line not
    /// completed within the request deadline; `invalid_request` for a
    /// request, a notification for another call or stream, or anything
    /// after `stream.end`; `internal` if the live input was never opened.
    /// Every error closes the connection after the response.
    pub fn next_live_input(&mut self, read: bool) -> Result<LiveInput, HelperError> {
        let r = self.next_live_input_inner(read);
        if r.is_err() && !self.conn.peer_gone {
            self.conn.close_after = true;
        }
        r
    }

    fn next_live_input_inner(&mut self, read: bool) -> Result<LiveInput, HelperError> {
        let id = self.id;
        let deadline = self.conn.deadline;
        let conn = &mut *self.conn;
        let Some(state) = self.live.as_mut() else {
            return Err(HelperError::internal("the live input stream is not open"));
        };
        if read {
            match conn.reader.fill() {
                Ok(0) => {
                    conn.peer_gone = true;
                    return Err(HelperError::new(
                        ErrorKind::Io,
                        "connection closed during the input stream",
                    ));
                }
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) => {}
                Err(_) => {
                    conn.peer_gone = true;
                    return Err(HelperError::new(
                        ErrorKind::Io,
                        "connection failed during the input stream",
                    ));
                }
            }
        }
        let line = match conn.reader.poll_line(limits::CLIENT_LINE) {
            Ok(Some(line)) => line,
            Ok(None) => {
                if conn.reader.has_buffered() {
                    let since = *state.partial_since.get_or_insert_with(Instant::now);
                    if since.elapsed() > deadline {
                        return Err(HelperError::parse_error(
                            "an input line was not completed within the request deadline",
                        ));
                    }
                } else {
                    state.partial_since = None;
                }
                return Ok(LiveInput::Pending);
            }
            Err(e @ FrameError::TooLong { limit }) => {
                return Err(HelperError::parse_error(e.to_string()).with("limit", limit));
            }
            Err(e @ FrameError::Truncated { .. }) => {
                return Err(HelperError::parse_error(e.to_string()));
            }
        };
        state.partial_since = conn.reader.has_buffered().then(Instant::now);
        let note = match decode_client_message(&line) {
            Ok(ClientMessage::Notification(n)) => n,
            Ok(ClientMessage::Request(_)) => {
                return Err(HelperError::invalid_request(
                    "a request arrived before this call's response",
                ));
            }
            Err(e) => return Err(e.error),
        };
        let event = decode_stream_event(&note).unwrap_or_else(|| {
            Err(HelperError::invalid_request(format!(
                "unexpected notification {:?}",
                note.method
            )))
        })?;
        match event {
            StreamEvent::Data {
                id: i,
                stream,
                bytes,
            } if i == id && stream == STREAM_IN && !state.ended => {
                state.total = state.total.saturating_add(bytes.len() as u64);
                if state.total > state.max {
                    return Err(HelperError::limit_exceeded(
                        "stream_in_total",
                        state.max,
                        state.total,
                    ));
                }
                Ok(LiveInput::Data(bytes))
            }
            StreamEvent::End { id: i, stream }
                if i == id && stream == STREAM_IN && !state.ended =>
            {
                state.ended = true;
                Ok(LiveInput::End)
            }
            _ => Err(HelperError::invalid_request(
                "stream notification for another call or stream, or after stream.end",
            )),
        }
    }

    /// After the handler: consume a declared input stream it never read, so
    /// the next line on the connection is the client's next request. The
    /// bytes are discarded. Anything that is not exactly this call's stream
    /// 0 within its declared length (and the op's limit) closes the
    /// connection after the response instead.
    ///
    /// A live input that has not reached `stream.end` is not drained (the
    /// client may be waiting for the response before it ends the stream):
    /// the connection closes after the response.
    fn finish_input(&mut self) {
        if let Some(live) = &self.live {
            if !live.ended {
                self.conn.close_after = true;
            }
            return;
        }
        if self.input_consumed || self.conn.peer_gone || self.conn.close_after {
            return;
        }
        let Some((declared, bound)) = self.declared_input.take() else {
            return;
        };
        if declared.stream != STREAM_IN || declared.length > bound {
            self.conn.close_after = true;
            return;
        }
        let deadline = Instant::now() + self.conn.deadline;
        let mut total: u64 = 0;
        loop {
            let line = match self.conn.read_line(limits::CLIENT_LINE, Some(deadline)) {
                Ok(Some(line)) => line,
                Ok(None) | Err(FrameReadError::Io(_)) => {
                    self.conn.peer_gone = true;
                    return;
                }
                Err(FrameReadError::Frame(_)) => {
                    self.conn.close_after = true;
                    return;
                }
            };
            let event = match decode_client_message(&line) {
                Ok(ClientMessage::Notification(n)) => decode_stream_event(&n),
                _ => None,
            };
            match event {
                Some(Ok(StreamEvent::Data { id, stream, bytes }))
                    if id == self.id && stream == STREAM_IN =>
                {
                    total = total.saturating_add(bytes.len() as u64);
                    if total > declared.length {
                        self.conn.close_after = true;
                        return;
                    }
                }
                Some(Ok(StreamEvent::End { id, stream }))
                    if id == self.id && stream == STREAM_IN =>
                {
                    return;
                }
                _ => {
                    self.conn.close_after = true;
                    return;
                }
            }
        }
    }

    /// Send `bytes` on output stream `stream` (1 or 2), in chunks of at most
    /// 64 KiB. Blocks while the client reads slowly — the socket is the
    /// backpressure (§4.3) — up to [`limits::WRITE_STALL`] per write.
    ///
    /// # Errors
    ///
    /// `internal` for a stream that is not an output stream; `io` when the
    /// peer went away or stalled.
    pub fn write_output(&mut self, stream: u8, bytes: &[u8]) -> Result<(), HelperError> {
        if stream != STREAM_OUT && stream != STREAM_ERR {
            return Err(HelperError::internal(format!(
                "stream {stream} is not an output stream"
            )));
        }
        for note in data_notifications(self.id, stream, bytes) {
            self.conn.send(&note.to_line());
            if self.conn.peer_gone {
                return Err(HelperError::new(
                    ErrorKind::Io,
                    "connection closed or stalled during the output stream",
                ));
            }
        }
        Ok(())
    }
}

type Handler = Box<
    dyn Fn(&mut CallContext<'_>, Option<Map<String, Value>>) -> Result<Value, HelperError>
        + Send
        + Sync,
>;

/// Maps each implemented method to its handler.
///
/// `meta.hello` and `lock.session` are the server's own and are never looked
/// up here; every other catalogue method without a handler answers
/// `unsupported_operation`.
#[derive(Default)]
pub struct Dispatcher {
    handlers: BTreeMap<Method, Handler>,
}

impl Dispatcher {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a typed handler for `O`. Params are decoded into
    /// `O::Params` (a decode failure is `schema`) before the handler runs.
    /// An input stream the params declare ([`Op::input_stream`]) and the
    /// handler does not read is consumed after it returns.
    pub fn register<O, F>(&mut self, handler: F) -> &mut Self
    where
        O: Op + 'static,
        F: Fn(&mut CallContext<'_>, O::Params) -> Result<O::Result, HelperError>
            + Send
            + Sync
            + 'static,
    {
        self.handlers.insert(
            O::METHOD,
            Box::new(move |ctx, params| {
                ctx.input_max = O::INPUT_MAX;
                let params = match parse_params::<O::Params>(params) {
                    Ok(p) => p,
                    Err(e) => {
                        // The scanned declaration stays, under this op's
                        // own limit.
                        ctx.declared_input =
                            ctx.declared_input.take().map(|(d, _)| (d, O::INPUT_MAX));
                        return Err(e);
                    }
                };
                ctx.declared_input = O::input_stream(&params).map(|d| (d.clone(), O::INPUT_MAX));
                result_value(&handler(ctx, params)?)
            }),
        );
        self
    }

    /// The methods with a registered handler.
    pub fn methods(&self) -> impl Iterator<Item = Method> + '_ {
        self.handlers.keys().copied()
    }
}

/// The state of an open session: S3's held lock set. Dropping it ends the
/// session.
pub trait SessionGuard: Send {
    /// For handlers to reach the concrete type.
    fn as_any_mut(&mut self) -> &mut dyn Any;
}

/// Opens a session from a `lock.session` request (S3).
pub trait SessionOpener: Send + Sync {
    /// # Errors
    ///
    /// Any failure to acquire the declared keys; the connection then ends.
    fn open(
        &self,
        ctx: &mut CallContext<'_>,
        params: LockSessionParams,
    ) -> Result<(LockSessionResult, Box<dyn SessionGuard>), HelperError>;
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

/// The connection loop. Built once per process, run once per connection.
pub struct Server {
    policy: Box<dyn PolicySource>,
    host: Box<dyn HostFacts>,
    dispatcher: Dispatcher,
    sessions: Option<Box<dyn SessionOpener>>,
    log: Box<dyn CallLog>,
    idle_timeout: Duration,
    request_deadline: Duration,
    /// What `meta.hello` reports as `op_digests`, when not this build's own.
    op_digests: Option<BTreeMap<String, OpDigest>>,
    /// What `meta.hello` reports as `helper_version`, when not this build's.
    helper_version: Option<String>,
    /// The ops served when the policy does not load.
    recovery: Option<Recovery>,
}

/// The ops served when the policy does not load ([`Server::with_recovery`]).
struct Recovery {
    dispatcher: Dispatcher,
    /// The non-root peer served besides root, if any.
    peer_uid: Option<u32>,
}

/// The op set a connection is served from: the server's own, or the
/// recovery set.
#[derive(Clone, Copy)]
struct View<'s> {
    dispatcher: &'s Dispatcher,
    sessions: Option<&'s dyn SessionOpener>,
}

impl View<'_> {
    /// Every op this view serves, as `meta.hello` lists it.
    fn ops(self) -> Vec<Method> {
        let mut ops: Vec<Method> = self.dispatcher.methods().collect();
        ops.push(Method::MetaHello);
        if self.sessions.is_some() {
            ops.push(Method::LockSession);
        }
        ops.sort();
        ops.dedup();
        ops
    }
}

impl Server {
    pub fn new(
        policy: Box<dyn PolicySource>,
        host: Box<dyn HostFacts>,
        dispatcher: Dispatcher,
    ) -> Self {
        Self {
            policy,
            host,
            dispatcher,
            sessions: None,
            log: Box::new(StderrLog),
            idle_timeout: limits::SESSION_IDLE,
            request_deadline: limits::REQUEST_DEADLINE,
            op_digests: None,
            helper_version: None,
            recovery: None,
        }
    }

    /// Report `version` as `meta.hello`'s `helper_version` in place of this
    /// build's own, so a test can stand in for a helper of another release.
    #[must_use]
    pub fn with_helper_version(mut self, version: String) -> Self {
        self.helper_version = Some(version);
        self
    }

    /// Serve `dispatcher`'s ops, and `meta.hello`, when the policy does not
    /// load, instead of refusing every connection: the ops that can repair a
    /// broken policy (`policy.sync`). Only root and `peer_uid` are served —
    /// with no policy there is no policy `peer_uid` to compare with — one call
    /// per connection and no session. `meta.hello` then reports an empty
    /// `policy_digest` and `peer_uid` (or 0). Every other peer, and every
    /// other op, is refused as without recovery.
    #[must_use]
    pub fn with_recovery(mut self, dispatcher: Dispatcher, peer_uid: Option<u32>) -> Self {
        self.recovery = Some(Recovery {
            dispatcher,
            peer_uid,
        });
        self
    }

    fn view(&self) -> View<'_> {
        View {
            dispatcher: &self.dispatcher,
            sessions: self.sessions.as_deref(),
        }
    }

    /// Enable sessions (§4.2) with `opener` handling `lock.session`.
    #[must_use]
    pub fn with_sessions(mut self, opener: Box<dyn SessionOpener>) -> Self {
        self.sessions = Some(opener);
        self
    }

    #[must_use]
    pub fn with_log(mut self, log: Box<dyn CallLog>) -> Self {
        self.log = log;
        self
    }

    /// How long the helper waits for the first byte of a request before it
    /// closes the connection. Defaults to [`limits::SESSION_IDLE`].
    #[must_use]
    pub fn with_idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = timeout;
        self
    }

    /// How long a started request line, or an input stream, may take to
    /// complete. Defaults to [`limits::REQUEST_DEADLINE`]; tests shorten it.
    #[must_use]
    pub fn with_request_deadline(mut self, deadline: Duration) -> Self {
        self.request_deadline = deadline;
        self
    }

    /// Report `digests` as `meta.hello`'s `op_digests` in place of this
    /// build's own (an empty map reports none), so a test can stand in for a
    /// helper of another build.
    #[must_use]
    pub fn with_op_digests(mut self, digests: BTreeMap<String, OpDigest>) -> Self {
        self.op_digests = Some(digests);
        self
    }

    /// The `op_digests` `meta.hello` reports: this build's digest of every op
    /// in `ops`, or the map [`with_op_digests`](Self::with_op_digests) set.
    fn op_digests(&self, ops: &[Method]) -> BTreeMap<String, OpDigest> {
        if let Some(d) = &self.op_digests {
            return d.clone();
        }
        ops.iter()
            .filter_map(|m| op_digest(*m).map(|d| (m.as_str().to_string(), d.clone())))
            .collect()
    }

    /// Every op this helper serves, as `meta.hello` lists it.
    pub fn ops(&self) -> Vec<Method> {
        self.view().ops()
    }

    /// The ops served when the policy does not load: `None` without
    /// recovery ([`with_recovery`](Self::with_recovery)).
    pub fn recovery_ops(&self) -> Option<Vec<Method>> {
        self.recovery.as_ref().map(|r| {
            View {
                dispatcher: &r.dispatcher,
                sessions: None,
            }
            .ops()
        })
    }

    fn hello(&self, view: View<'_>, policy: &dyn PeerPolicy) -> HelloResult {
        let ops = view.ops();
        HelloResult {
            protocol: PROTOCOL_RANGE,
            helper_version: self
                .helper_version
                .clone()
                .unwrap_or_else(|| BUILD_VERSION.to_string()),
            platform: self.host.platform(),
            ops: ops.iter().map(|m| m.as_str().to_string()).collect(),
            features: self.host.features(),
            policy_digest: policy.digest().to_string(),
            peer_uid: policy.peer_uid(),
            op_digests: self.op_digests(&ops),
        }
    }

    /// Serve one connection: `read` and `write` are the same socket (fd 0 and
    /// fd 1 under systemd). Returns when the connection is done; never
    /// panics on anything the peer sends.
    pub fn serve(&self, read: UnixStream, write: UnixStream) {
        // Failing to set a timeout only means a read or write may block
        // longer; the connection is still served.
        let _ = write.set_write_timeout(Some(limits::WRITE_STALL));
        let mut conn = Conn {
            reader: FrameReader::new(read),
            writer: write,
            idle: self.idle_timeout,
            deadline: self.request_deadline,
            peer_gone: false,
            close_after: false,
        };

        // §3.4: before reading a byte.
        let peer = match peer_cred(conn.reader.get_ref()) {
            Ok(p) => p,
            Err(e) => {
                log_line(format_args!("cannot read peer credentials: {e}"));
                conn.refuse_unread(HelperError::internal("cannot read peer credentials"));
                return;
            }
        };
        let (policy, view): (Box<dyn PeerPolicy>, View<'_>) = match self.policy.load() {
            Ok(p) => {
                if peer.uid != 0 && peer.uid != p.peer_uid() {
                    log_line(format_args!("refused peer uid {}", peer.uid));
                    conn.refuse_unread(HelperError::unauthorized(peer.uid));
                    return;
                }
                (p, self.view())
            }
            Err(e) => match &self.recovery {
                // Fail closed: root, or the one uid recovery names.
                Some(r) if peer.uid == 0 || Some(peer.uid) == r.peer_uid => {
                    log_line(format_args!(
                        "policy not loaded ({e}); serving the recovery ops to uid {}",
                        peer.uid
                    ));
                    let policy = StaticPolicy {
                        peer_uid: r.peer_uid.unwrap_or(0),
                        digest: String::new(),
                    };
                    let view = View {
                        dispatcher: &r.dispatcher,
                        sessions: None,
                    };
                    (Box::new(policy), view)
                }
                _ => {
                    log_line(format_args!("refusing to serve: {e}"));
                    // Only root may learn that the policy is broken; any other
                    // peer is told what it would be told anyway.
                    let refusal = if peer.uid == 0 {
                        HelperError::internal("the helper refuses to serve")
                            .with("reason", "policy")
                    } else {
                        HelperError::unauthorized(peer.uid)
                    };
                    conn.refuse_unread(refusal);
                    return;
                }
            },
        };

        let Some(first) = self.read_request(&mut conn) else {
            return;
        };
        if first.method == Method::LockSession.as_str() {
            self.serve_session(view, &mut conn, peer, &*policy, first);
        } else {
            let id = first.id;
            let outcome = self.dispatch(view, &mut conn, peer, &*policy, first, None);
            if conn.peer_gone {
                return;
            }
            conn.respond_last(Some(id), outcome);
            self.refuse_extra(&mut conn, "one call per connection outside a session");
        }
    }

    fn serve_session(
        &self,
        view: View<'_>,
        conn: &mut Conn,
        peer: PeerCred,
        policy: &dyn PeerPolicy,
        first: Request,
    ) {
        let id = first.id;
        let started = Instant::now();
        let declared_input =
            declared_input_in(first.params.as_ref()).map(|d| (d, limits::STREAM_IN_EXEC));
        let mut ctx = CallContext {
            id,
            method: Method::LockSession,
            peer,
            policy,
            conn: &mut *conn,
            session: None,
            declared_input,
            input_max: limits::STREAM_IN_CONTENT,
            input_consumed: false,
            live: None,
        };
        let opened = match view.sessions {
            None => Err(HelperError::unsupported_operation(
                Method::LockSession.as_str(),
            )),
            Some(opener) => parse_params::<LockSessionParams>(first.params)
                .and_then(|params| opener.open(&mut ctx, params)),
        };
        ctx.finish_input();
        let (result, mut guard) = match opened {
            Ok(pair) => pair,
            Err(e) => {
                self.log_call(peer, Method::LockSession.as_str(), &Err(e.clone()), started);
                if conn.peer_gone {
                    return;
                }
                conn.respond_last(Some(id), Err(e));
                self.refuse_extra(conn, "one call per connection outside a session");
                return;
            }
        };
        let outcome = result_value(&result);
        self.log_call(peer, Method::LockSession.as_str(), &outcome, started);
        if conn.peer_gone {
            return;
        }
        let early = !conn.close_after && conn.has_pending();
        let closes = conn.respond(Some(id), outcome);
        if early {
            self.refuse_extra(conn, "requests in a session are strictly sequential");
            return;
        }
        if closes {
            return;
        }

        while !conn.peer_gone {
            let Some(req) = self.read_request(conn) else {
                break;
            };
            let id = req.id;
            let outcome = self.dispatch(view, conn, peer, policy, req, Some(&mut *guard));
            if conn.peer_gone {
                break;
            }
            let early = !conn.close_after && conn.has_pending();
            let closes = conn.respond(Some(id), outcome);
            if early {
                self.refuse_extra(conn, "requests in a session are strictly sequential");
                break;
            }
            if closes {
                break;
            }
        }
        // Dropping the guard ends the session (S3 releases its locks).
        drop(guard);
    }

    /// Read the next request. Every failure is answered here (when the peer
    /// can still hear it) and yields `None`, which ends the connection.
    fn read_request(&self, conn: &mut Conn) -> Option<Request> {
        let line = match conn.read_line(limits::REQUEST_LINE, None) {
            Ok(Some(line)) => line,
            // A clean close, an idle or deadline timeout, or a dead peer.
            Ok(None) | Err(FrameReadError::Io(_)) => return None,
            Err(FrameReadError::Frame(e)) => {
                let err = match e {
                    FrameError::TooLong { limit } => {
                        HelperError::parse_error(e.to_string()).with("limit", limit)
                    }
                    FrameError::Truncated { len } => {
                        HelperError::parse_error(e.to_string()).with("len", len)
                    }
                };
                conn.respond_last(None, Err(err));
                return None;
            }
        };
        match decode_client_message(&line) {
            Ok(ClientMessage::Request(r)) => Some(r),
            Ok(ClientMessage::Notification(_)) => {
                conn.respond_last(
                    None,
                    Err(HelperError::invalid_request(
                        "expected a request, got a notification",
                    )),
                );
                None
            }
            Err(e) => {
                conn.respond_last(e.id, Err(e.error));
                None
            }
        }
    }

    /// After a response that ends the connection: if the client already sent
    /// more, answer it `invalid_request` (§4.1, §4.2) before closing.
    fn refuse_extra(&self, conn: &mut Conn, why: &str) {
        if conn.peer_gone || conn.close_after || !conn.has_pending() {
            return;
        }
        let deadline = Instant::now() + conn.deadline;
        let id = match conn.read_line(limits::REQUEST_LINE, Some(deadline)) {
            Ok(Some(line)) => decode_client_message(&line).ok().and_then(|m| match m {
                ClientMessage::Request(r) => Some(r.id),
                ClientMessage::Notification(_) => None,
            }),
            _ => None,
        };
        conn.respond_last(id, Err(HelperError::invalid_request(why)));
    }

    fn dispatch<'a>(
        &self,
        view: View<'_>,
        conn: &'a mut Conn,
        peer: PeerCred,
        policy: &'a dyn PeerPolicy,
        req: Request,
        session: Option<&'a mut (dyn SessionGuard + 'static)>,
    ) -> Result<Value, HelperError> {
        let started = Instant::now();
        let method = Method::from_wire(&req.method);
        let declared_input =
            declared_input_in(req.params.as_ref()).map(|d| (d, limits::STREAM_IN_EXEC));
        let mut ctx = CallContext {
            id: req.id,
            method: method.unwrap_or(Method::MetaHello),
            peer,
            policy,
            conn,
            session,
            declared_input,
            input_max: limits::STREAM_IN_CONTENT,
            input_consumed: false,
            live: None,
        };
        let outcome = match method {
            None => Err(HelperError::unsupported_operation(&req.method)),
            Some(Method::MetaHello) => parse_params::<NoParams>(req.params)
                .and_then(|NoParams {}| result_value(&self.hello(view, policy))),
            Some(Method::LockSession) => Err(HelperError::invalid_request(
                "lock.session must be a connection's first request",
            )),
            Some(method) => match view.dispatcher.handlers.get(&method) {
                None => Err(HelperError::unsupported_operation(method.as_str())),
                Some(handler) => handler(&mut ctx, req.params),
            },
        };
        let closes = matches!(&outcome, Err(e) if e.kind.closes_connection());
        if !closes {
            ctx.finish_input();
        }
        self.log_call(peer, &req.method, &outcome, started);
        outcome
    }

    fn log_call(
        &self,
        peer: PeerCred,
        op: &str,
        outcome: &Result<Value, HelperError>,
        started: Instant,
    ) {
        self.log.record(&CallRecord {
            peer_uid: peer.uid,
            op,
            code: outcome.as_ref().map_or_else(|e| e.code, |_| 0),
            duration: started.elapsed(),
        });
    }
}
