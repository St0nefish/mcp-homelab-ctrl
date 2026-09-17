//! Vendored wire types for `secrets-agent`'s client<->daemon protocol, plus
//! the length-prefixed JSON framing they ride on.
//!
//! # Provenance and drift risk
//!
//! These types mirror `secrets-agent::proto` (`secrets-agent/src/proto.rs`)
//! and `secrets-agent::transport` (`secrets-agent/src/transport.rs`)
//! byte-for-byte in wire shape. We vendor rather than depend on the
//! published `secrets-agent` crate because PR CI has no token for the
//! private Gitea cargo registry that crate publishes to.
//!
//! **Keep this in lockstep with `secrets-agent`.** `secrets-agent` has no
//! version handshake on the wire today (see the doc comment at the top of
//! its `proto.rs`): a mismatch between what this module expects and what a
//! deployed `secrets-agentd` actually speaks is a hard failure, not a
//! graceful fallback. Concretely: `#[serde(other)] Unknown` here (as
//! upstream) only catches a *new unit variant* the daemon might send; a new
//! *data-carrying* variant fails to deserialize, which `client::fetch` turns
//! into [`crate::error::HlError::ResolverUnreachable`]. A version handshake
//! is tracked as planned work upstream (secrets-agent's "0.2 version
//! handshake" note); until it lands, changing `secrets-agent`'s
//! `ClientRequest` / `DaemonReply` / `AgentError` wire shapes requires
//! updating this file in the same change.
//!
//! Only the subset a client needs is reproduced here:
//! - `ClientRequest::Get` / `Resolve` — mirrors
//!   `secrets-agent/src/proto.rs:34-60`. `resolver::client::fetch` only ever
//!   sends `Get`; `Resolve` is reproduced for shape-fidelity with upstream
//!   and future bundle-based resolution.
//! - `DaemonReply::Value` / `Resolved` / `Error`, plus the hand-written
//!   `Debug` redaction — mirrors `secrets-agent/src/proto.rs:66-116`.
//! - `ResolvedSecret` and its redacted `Debug` — mirrors
//!   `secrets-agent/src/proto.rs:203-227`.
//! - `AgentError` — mirrors `secrets-agent/src/proto.rs:230-253` exactly,
//!   including its `#[error(...)]` display strings, which `client.rs`
//!   pattern-matches on to classify a daemon-side denial.
//! - Framing (`write_frame` / `read_frame` / `MAX_FRAME_LEN`) — mirrors
//!   `secrets-agent/src/transport.rs:1-93` byte-for-byte: a 4-byte
//!   big-endian length prefix followed by UTF-8 JSON, capped at 16 MiB.

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Maximum accepted frame size. Mirrors
/// `secrets-agent::transport::MAX_FRAME_LEN` (`secrets-agent/src/transport.rs:18`)
/// exactly — this bound must match the daemon's, or a legitimate reply could
/// be rejected (or a malicious/garbage one accepted) on one side but not the
/// other.
pub const MAX_FRAME_LEN: u32 = 16 * 1024 * 1024;

/// Client -> daemon request. Mirrors
/// `secrets-agent::proto::ClientRequest` (`secrets-agent/src/proto.rs:34-60`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "t", content = "c")]
pub enum ClientRequest {
    /// Resolve all env vars for a named service bundle. Not sent by
    /// [`super::client::fetch`] today; reproduced for shape-fidelity with
    /// upstream and for future bundle-based resolution.
    Resolve { service: String },
    /// Fetch a single field value from a vault item.
    ///
    /// `field` carries the literal field name, or `<field>?attribute=otp`
    /// for a live TOTP code (the `op read` query-string syntax for "the
    /// current code" rather than the stored seed) — see
    /// [`super::Attribute`] and [`super::OpRef`].
    Get {
        vault: String,
        item: String,
        field: String,
    },
    /// Catch-all for unit variants introduced by a newer daemon. Only a
    /// future *unit* variant (no `"c"` field) is caught this way — see the
    /// module doc's note on drift risk.
    #[serde(other)]
    Unknown,
}

/// Daemon -> client reply. Mirrors `secrets-agent::proto::DaemonReply`
/// (`secrets-agent/src/proto.rs:66-95`).
// SECURITY: Debug is hand-implemented below to redact the `Value`/`Resolved`
// payloads. Do NOT add #[derive(Debug)] — it would dump plaintext secrets in
// logs. The test `daemon_reply_value_debug_redacts` guards this invariant.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "t", content = "c")]
pub enum DaemonReply {
    /// Successful resolution of a service bundle's secrets.
    Resolved(ResolvedSecret),
    /// A typed error from the daemon.
    Error(AgentError),
    /// Single field value in response to a [`ClientRequest::Get`].
    ///
    /// **WARNING:** this variant carries a plaintext secret value. It must
    /// never be logged, printed, or included in any diagnostic string.
    /// [`super::client::fetch`] moves this straight into a
    /// [`super::SecretValue`] without ever formatting it.
    Value(String),
    /// Catch-all for unit variants introduced by a newer daemon.
    #[serde(other)]
    Unknown,
}

impl std::fmt::Debug for DaemonReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DaemonReply::Resolved(rs) => f.debug_tuple("Resolved").field(rs).finish(),
            DaemonReply::Error(e) => f.debug_tuple("Error").field(e).finish(),
            // Redact the secret value — never expose in logs or diagnostics.
            DaemonReply::Value(_) => write!(f, "Value(<redacted>)"),
            DaemonReply::Unknown => write!(f, "Unknown"),
        }
    }
}

/// A resolved secret: ordered env-var name/value pairs for a service.
/// Mirrors `secrets-agent::proto::ResolvedSecret`
/// (`secrets-agent/src/proto.rs:203-215`).
// SECURITY: Debug is hand-implemented below to redact values. Do NOT add
// #[derive(Debug)]. The test `resolved_secret_debug_redacts_values` guards
// this invariant.
#[derive(Clone, Serialize, Deserialize)]
pub struct ResolvedSecret {
    pub service: String,
    /// Ordered list of `(VAR_NAME, value)` pairs.
    ///
    /// **WARNING: values MUST NOT be logged, printed, or included in any
    /// diagnostic output.** Treat each value as an opaque secret at rest.
    pub vars: Vec<(String, String)>,
}

impl std::fmt::Debug for ResolvedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedSecret")
            .field("service", &self.service)
            .field(
                "vars",
                &format_args!("[{} entries redacted]", self.vars.len()),
            )
            .finish()
    }
}

/// Typed error returned by the daemon to the client. Mirrors
/// `secrets-agent::proto::AgentError` (`secrets-agent/src/proto.rs:230-253`)
/// exactly, including its `#[error(...)]` display strings.
///
/// `client.rs` pattern-matches on the *rendered text* of
/// `AgentError::BackendError` to detect an allowlist denial: `secrets-agentd`
/// has no dedicated "denied" wire variant — its
/// `helper_error_to_agent_error` flattens the helper's
/// `HelperError::NotAllowed` / `PathNotAllowed` into
/// `AgentError::BackendError("not allowed")` /
/// `AgentError::BackendError("helper rejected the request path")`
/// (`secrets-agent/src/bin/secrets-agentd.rs:211-224`).
#[derive(Debug, Clone, Serialize, Deserialize, thiserror::Error)]
#[serde(tag = "t", content = "c")]
pub enum AgentError {
    #[error("unknown service: {0}")]
    UnknownService(String),
    #[error("helper unavailable: {0}")]
    HelperUnavailable(String),
    #[error("backend error: {0}")]
    BackendError(String),
    #[error("internal error: {0}")]
    Internal(String),
    /// Catch-all for unit error variants introduced by a newer daemon.
    #[serde(other)]
    #[error(
        "unrecognized error from daemon (version mismatch — is the daemon newer than this client?)"
    )]
    Unknown,
}

// ---------------------------------------------------------------------------
// Framing — mirrors secrets-agent::transport (secrets-agent/src/transport.rs)
// ---------------------------------------------------------------------------

/// Framing-layer failure. Distinct from [`crate::error::HlError`] so this
/// module has no dependency on the error taxonomy of any one caller;
/// `client.rs` is the single place that maps a `FramingError` onto an
/// `HlError` variant.
#[derive(Debug, thiserror::Error)]
pub enum FramingError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to serialize frame: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("serialized frame is {size} bytes, exceeds MAX_FRAME_LEN ({max})")]
    TooLargeToSend { size: usize, max: u32 },
    #[error("incoming frame length {len} exceeds MAX_FRAME_LEN ({max})")]
    IncomingTooLarge { len: u32, max: u32 },
    #[error("truncated frame: got {filled} of 4 length-prefix bytes before EOF")]
    TruncatedPrefix { filled: usize },
    /// A complete frame arrived (the length prefix was honest and all bytes
    /// were read) but could not be deserialized into the target type — most
    /// likely an incompatible peer version (see the module doc). Never
    /// includes the frame's bytes: it may carry secret material.
    #[error(
        "received a complete {len}-byte frame that could not be decoded (incompatible peer version?)"
    )]
    Undecodable { len: u32 },
}

/// Write one length-prefixed JSON frame: a u32 big-endian length, then the
/// UTF-8 JSON bytes. Flushes before returning. Never logs the payload.
pub async fn write_frame<W, T>(w: &mut W, msg: &T) -> Result<(), FramingError>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let bytes = serde_json::to_vec(msg)?;
    if bytes.len() > MAX_FRAME_LEN as usize {
        return Err(FramingError::TooLargeToSend {
            size: bytes.len(),
            max: MAX_FRAME_LEN,
        });
    }
    let len = bytes.len() as u32;
    w.write_all(&len.to_be_bytes()).await?;
    w.write_all(&bytes).await?;
    w.flush().await?;
    Ok(())
}

/// Read one length-prefixed JSON frame and deserialize it.
///
/// Returns:
/// - `Ok(None)` — the peer closed the connection cleanly at a frame boundary.
/// - `Ok(Some(value))` — a complete frame was received and deserialized.
/// - `Err(e)` — mid-frame truncation, a declared length exceeding
///   [`MAX_FRAME_LEN`], or a JSON deserialization failure.
pub async fn read_frame<R, T>(r: &mut R) -> Result<Option<T>, FramingError>
where
    R: AsyncRead + Unpin,
    T: serde::de::DeserializeOwned,
{
    let mut len_buf = [0u8; 4];
    let mut filled = 0;
    while filled < 4 {
        let n = r.read(&mut len_buf[filled..]).await?;
        if n == 0 {
            if filled == 0 {
                return Ok(None); // clean close at a frame boundary
            }
            return Err(FramingError::TruncatedPrefix { filled });
        }
        filled += n;
    }

    let len = u32::from_be_bytes(len_buf);
    if len > MAX_FRAME_LEN {
        return Err(FramingError::IncomingTooLarge {
            len,
            max: MAX_FRAME_LEN,
        });
    }
    let mut buf = vec![0u8; len as usize];
    r.read_exact(&mut buf).await?;
    // The bytes arrived intact (read_exact succeeded), so a serde error here
    // most likely means an incompatible peer. Do NOT include buf contents in
    // the error — the frame may carry secret material.
    serde_json::from_slice(&buf)
        .map(Some)
        .map_err(|_| FramingError::Undecodable { len })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip_json<T>(value: &T) -> T
    where
        T: Serialize + for<'de> Deserialize<'de>,
    {
        let bytes = serde_json::to_vec(value).expect("serialize");
        serde_json::from_slice(&bytes).expect("deserialize")
    }

    #[test]
    fn client_request_get_round_trip() {
        let req = ClientRequest::Get {
            vault: "homelab".into(),
            item: "n8n".into(),
            field: "api_key".into(),
        };
        let rt: ClientRequest = round_trip_json(&req);
        let ClientRequest::Get { vault, item, field } = rt else {
            panic!("wrong variant");
        };
        assert_eq!(vault, "homelab");
        assert_eq!(item, "n8n");
        assert_eq!(field, "api_key");
    }

    #[test]
    fn adjacent_tag_wire_shape() {
        let req = ClientRequest::Get {
            vault: "v".into(),
            item: "i".into(),
            field: "f".into(),
        };
        let json = serde_json::to_string(&req).expect("serialize");
        assert!(json.contains(r#""t":"Get""#), "got: {json}");
        assert!(json.contains(r#""c":"#), "got: {json}");
    }

    #[test]
    fn daemon_reply_value_round_trip() {
        let reply = DaemonReply::Value("super-secret-value".into());
        let rt: DaemonReply = round_trip_json(&reply);
        let DaemonReply::Value(v) = rt else {
            panic!("wrong variant");
        };
        assert_eq!(v, "super-secret-value");
    }

    #[test]
    fn daemon_reply_value_debug_redacts() {
        let reply = DaemonReply::Value("top-secret-value".into());
        let debug_str = format!("{reply:?}");
        assert!(
            !debug_str.contains("top-secret-value"),
            "DaemonReply::Value debug must redact the payload, got: {debug_str}"
        );
        assert!(debug_str.contains("<redacted>"), "got: {debug_str}");
    }

    #[test]
    fn resolved_secret_debug_redacts_values() {
        let rs = ResolvedSecret {
            service: "my-svc".into(),
            vars: vec![("MY_SECRET".into(), "top-secret-value".into())],
        };
        let debug_str = format!("{rs:?}");
        assert!(!debug_str.contains("top-secret-value"), "got: {debug_str}");
        assert!(debug_str.contains("my-svc"), "got: {debug_str}");
    }

    #[test]
    fn daemon_reply_error_round_trip() {
        let reply = DaemonReply::Error(AgentError::BackendError("not allowed".into()));
        let rt: DaemonReply = round_trip_json(&reply);
        let DaemonReply::Error(AgentError::BackendError(msg)) = rt else {
            panic!("wrong variant");
        };
        assert_eq!(msg, "not allowed");
    }

    #[test]
    fn agent_error_unknown_tag_yields_unknown_variant() {
        let json = r#"{"t":"RateLimited"}"#;
        let err: AgentError = serde_json::from_str(json).expect("must not error");
        assert!(matches!(err, AgentError::Unknown), "got {err:?}");
    }

    // --- Framing ---

    #[derive(Serialize, Deserialize, PartialEq, Debug)]
    struct Msg {
        a: String,
        b: u32,
    }

    #[tokio::test]
    async fn framing_round_trips_request_and_reply() {
        let req = ClientRequest::Get {
            vault: "homelab".into(),
            item: "n8n".into(),
            field: "api_key".into(),
        };
        let mut buf: Vec<u8> = Vec::new();
        write_frame(&mut buf, &req).await.expect("write request");

        let reply = DaemonReply::Value("the-value".into());
        write_frame(&mut buf, &reply).await.expect("write reply");

        let mut cursor: &[u8] = &buf;
        let got_req: ClientRequest = read_frame(&mut cursor)
            .await
            .expect("read request")
            .expect("some");
        assert!(matches!(got_req, ClientRequest::Get { .. }));

        let got_reply: DaemonReply = read_frame(&mut cursor)
            .await
            .expect("read reply")
            .expect("some");
        let DaemonReply::Value(v) = got_reply else {
            panic!("wrong variant");
        };
        assert_eq!(v, "the-value");
    }

    #[tokio::test]
    async fn framing_generic_round_trip() {
        let msg = Msg {
            a: "hello".into(),
            b: 7,
        };
        let mut buf: Vec<u8> = Vec::new();
        write_frame(&mut buf, &msg).await.expect("write");
        let mut cursor: &[u8] = &buf;
        let got: Msg = read_frame(&mut cursor).await.expect("read").expect("some");
        assert_eq!(got, msg);
    }

    #[tokio::test]
    async fn framing_clean_eof_returns_none() {
        let mut empty: &[u8] = &[];
        let result: Result<Option<Msg>, FramingError> = read_frame(&mut empty).await;
        assert!(matches!(result, Ok(None)), "got: {result:?}");
    }

    #[tokio::test]
    async fn framing_oversize_frame_is_rejected() {
        let bad_len = MAX_FRAME_LEN + 1;
        let mut buf = Vec::new();
        buf.extend_from_slice(&bad_len.to_be_bytes());
        buf.extend_from_slice(b"garbage");

        let mut cursor: &[u8] = &buf;
        let result: Result<Option<Msg>, FramingError> = read_frame(&mut cursor).await;
        assert!(
            matches!(result, Err(FramingError::IncomingTooLarge { .. })),
            "got: {result:?}"
        );
    }

    #[tokio::test]
    async fn framing_truncated_prefix_is_rejected() {
        let two_bytes: &[u8] = &[0x00, 0x01];
        let mut cursor = two_bytes;
        let result: Result<Option<Msg>, FramingError> = read_frame(&mut cursor).await;
        assert!(
            matches!(result, Err(FramingError::TruncatedPrefix { .. })),
            "got: {result:?}"
        );
    }

    #[tokio::test]
    async fn framing_undecodable_frame_is_rejected() {
        let garbage_json = b"not-json-at-all";
        let len = garbage_json.len() as u32;
        let mut buf: Vec<u8> = Vec::new();
        buf.extend_from_slice(&len.to_be_bytes());
        buf.extend_from_slice(garbage_json);

        let mut cursor: &[u8] = &buf;
        let result: Result<Option<Msg>, FramingError> = read_frame(&mut cursor).await;
        assert!(
            matches!(result, Err(FramingError::Undecodable { .. })),
            "got: {result:?}"
        );
    }
}
