//! The error model (§4.5).
//!
//! Every error response carries `error.data.kind`, and [`HelperError`] keeps
//! the whole `{code, kind, message, data}` so no kind is flattened to prose
//! below the CLI/MCP edge. The client maps each kind to exactly one
//! `HlError` at one conversion boundary (`hlctrl_core::priv_client`).

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

/// `error.data.kind`: the machine-readable class of a failure.
///
/// The wire kinds are the §4.5 table plus [`ErrorKind::InvalidInput`]. Two
/// kinds are produced by the client only and never sent by the helper:
/// [`ErrorKind::HelperUnavailable`] and [`ErrorKind::Protocol`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    /// -32700: malformed JSON, or a line over its limit.
    ParseError,
    /// -32600: not JSON-RPC 2.0; a batch; a second call outside a session;
    /// pipelining.
    InvalidRequest,
    /// -32601: the method is not in this helper's op set. `data.op`.
    UnsupportedOperation,
    /// -32602: params fail type or newtype validation. `data.field`.
    Schema,
    /// -32603: a helper bug, or a refusal to serve (`data.reason = "policy"`).
    Internal,
    /// -32001: policy, floor or path safety refused the target.
    Denied,
    /// -32002: the target does not exist.
    NotFound,
    /// -32003: a lock was not acquired within `wait_ms`.
    Locked,
    /// -32004: the CAS precondition failed.
    StaleRead,
    /// -32005: `compose config` rejected the project or the candidate.
    ValidationFailed,
    /// -32006: the bind policy refused a container-creating verb.
    BindDenied,
    /// -32007: exists, not empty, busy, hardlinked, is a mountpoint.
    Conflict,
    /// -32008: a node feature is absent.
    Unavailable,
    /// -32009: a size or count limit from §4.4. `data.limit`, `data.value`.
    LimitExceeded,
    /// -32010: a child program failed.
    CommandFailed,
    /// -32011: the peer uid is not allowed. `data.uid`.
    Unauthorized,
    /// -32012: a session lock rule was broken.
    LockViolation,
    /// -32013: a syscall failed outside the cases above.
    Io,
    /// -32014: a value the caller supplied is wrong in a way the schema cannot
    /// express — an input stream whose length or sha256 differs from its
    /// declaration (§4.3), an unknown account name (§7.1).
    InvalidInput,
    /// Client only: the forward is up, but the connection closed before the
    /// first response byte — the helper is not installed or not listening.
    /// Never `unreachable` (§4.5).
    HelperUnavailable,
    /// Client only: the helper's reply broke the protocol (malformed JSON, a
    /// line or chunk over its limit, a mismatched id, a missing response).
    Protocol,
    /// A kind this build does not know, sent by a newer helper. The code,
    /// message and data are kept as received.
    #[serde(other)]
    Unrecognized,
}

impl ErrorKind {
    /// The JSON-RPC `error.code` for this kind.
    pub const fn code(self) -> i32 {
        match self {
            ErrorKind::ParseError => -32700,
            ErrorKind::InvalidRequest => -32600,
            ErrorKind::UnsupportedOperation => -32601,
            ErrorKind::Schema => -32602,
            ErrorKind::Internal | ErrorKind::Unrecognized => -32603,
            ErrorKind::Denied => -32001,
            ErrorKind::NotFound => -32002,
            ErrorKind::Locked => -32003,
            ErrorKind::StaleRead => -32004,
            ErrorKind::ValidationFailed => -32005,
            ErrorKind::BindDenied => -32006,
            ErrorKind::Conflict => -32007,
            ErrorKind::Unavailable => -32008,
            ErrorKind::LimitExceeded => -32009,
            ErrorKind::CommandFailed => -32010,
            ErrorKind::Unauthorized => -32011,
            ErrorKind::LockViolation => -32012,
            ErrorKind::Io => -32013,
            ErrorKind::InvalidInput => -32014,
            ErrorKind::HelperUnavailable => -32000,
            ErrorKind::Protocol => -32099,
        }
    }

    /// The wire spelling, e.g. `"not_found"`.
    pub const fn as_str(self) -> &'static str {
        match self {
            ErrorKind::ParseError => "parse_error",
            ErrorKind::InvalidRequest => "invalid_request",
            ErrorKind::UnsupportedOperation => "unsupported_operation",
            ErrorKind::Schema => "schema",
            ErrorKind::Internal => "internal",
            ErrorKind::Denied => "denied",
            ErrorKind::NotFound => "not_found",
            ErrorKind::Locked => "locked",
            ErrorKind::StaleRead => "stale_read",
            ErrorKind::ValidationFailed => "validation_failed",
            ErrorKind::BindDenied => "bind_denied",
            ErrorKind::Conflict => "conflict",
            ErrorKind::Unavailable => "unavailable",
            ErrorKind::LimitExceeded => "limit_exceeded",
            ErrorKind::CommandFailed => "command_failed",
            ErrorKind::Unauthorized => "unauthorized",
            ErrorKind::LockViolation => "lock_violation",
            ErrorKind::Io => "io",
            ErrorKind::InvalidInput => "invalid_input",
            ErrorKind::HelperUnavailable => "helper_unavailable",
            ErrorKind::Protocol => "protocol",
            ErrorKind::Unrecognized => "unrecognized",
        }
    }

    /// Whether a helper answering with this kind must close the connection
    /// afterwards, even inside a session: the stream position is no longer
    /// trustworthy (§4.1, §4.2).
    pub const fn closes_connection(self) -> bool {
        matches!(self, ErrorKind::ParseError | ErrorKind::InvalidRequest)
    }
}

impl std::fmt::Display for ErrorKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `error.data` member saying the helper closes the connection after this
/// error.
pub const CONNECTION_FIELD: &str = "connection";
/// Its one value.
pub const CONNECTION_CLOSED: &str = "closed";

/// A helper error: the whole `{code, kind, message, data}` of a JSON-RPC error
/// object. `data` holds the kind-specific fields (§4.5) — everything in
/// `error.data` except `kind`.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[error("{kind}: {message}")]
pub struct HelperError {
    pub code: i32,
    pub kind: ErrorKind,
    pub message: String,
    pub data: Map<String, Value>,
}

impl HelperError {
    /// An error of `kind`, with the kind's own code and no data fields.
    pub fn new(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            code: kind.code(),
            kind,
            message: message.into(),
            data: Map::new(),
        }
    }

    /// Add one `data` field.
    #[must_use]
    pub fn with(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.data.insert(key.to_string(), value.into());
        self
    }

    /// A `data` field as a string, when it is one.
    pub fn data_str(&self, key: &str) -> Option<&str> {
        self.data.get(key).and_then(Value::as_str)
    }

    pub fn parse_error(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::ParseError, message)
    }

    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidRequest, message)
    }

    /// `-32601` for `op`, which may be a catalogue name or any string a
    /// caller sent.
    pub fn unsupported_operation(op: &str) -> Self {
        Self::new(
            ErrorKind::UnsupportedOperation,
            format!("{op:?} is not in this helper's op set"),
        )
        .with("op", op)
    }

    pub fn schema(field: &str, message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Schema, message).with("field", field)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::Internal, message)
    }

    pub fn invalid_input(message: impl Into<String>) -> Self {
        Self::new(ErrorKind::InvalidInput, message)
    }

    /// `limit_exceeded`, naming the limit and the offending value.
    pub fn limit_exceeded(limit: &str, max: u64, value: u64) -> Self {
        Self::new(
            ErrorKind::LimitExceeded,
            format!("{limit}: {value} exceeds the limit of {max}"),
        )
        .with("limit", limit)
        .with("max", max)
        .with("value", value)
    }

    /// Mark this error as the helper's last message on the connection:
    /// `data.connection = "closed"`. The helper marks every error it closes
    /// after, so a client never has to guess from the kind (§4.5).
    #[must_use]
    pub fn closing(self) -> Self {
        self.with(CONNECTION_FIELD, CONNECTION_CLOSED)
    }

    /// Whether the helper closes the connection after answering with this
    /// error. The one rule both sides use: the helper decides it once and
    /// writes it into the error ([`closing`](Self::closing)), and the client
    /// reads it here. A kind that always closes counts even unmarked.
    pub fn connection_closed(&self) -> bool {
        self.kind.closes_connection() || self.data_str(CONNECTION_FIELD) == Some(CONNECTION_CLOSED)
    }

    pub fn unauthorized(uid: u32) -> Self {
        Self::new(
            ErrorKind::Unauthorized,
            format!("peer uid {uid} is not allowed"),
        )
        .with("uid", uid)
    }
}

/// The wire shape of a JSON-RPC error object.
#[derive(Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
pub(super) struct ErrorObject {
    code: i32,
    message: String,
    data: ErrorData,
}

#[derive(Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
struct ErrorData {
    kind: ErrorKind,
    #[serde(flatten)]
    rest: Map<String, Value>,
}

impl Serialize for HelperError {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        // Only `kind` is reserved; a data field that tried to shadow it would
        // otherwise serialize twice.
        let mut rest = self.data.clone();
        rest.remove("kind");
        ErrorObject {
            code: self.code,
            message: self.message.clone(),
            data: ErrorData {
                kind: self.kind,
                rest,
            },
        }
        .serialize(s)
    }
}

impl<'de> Deserialize<'de> for HelperError {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let o = ErrorObject::deserialize(d)?;
        Ok(HelperError {
            code: o.code,
            kind: o.data.kind,
            message: o.message,
            data: o.data.rest,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WIRE_KINDS: &[(ErrorKind, i32)] = &[
        (ErrorKind::ParseError, -32700),
        (ErrorKind::InvalidRequest, -32600),
        (ErrorKind::UnsupportedOperation, -32601),
        (ErrorKind::Schema, -32602),
        (ErrorKind::Internal, -32603),
        (ErrorKind::Denied, -32001),
        (ErrorKind::NotFound, -32002),
        (ErrorKind::Locked, -32003),
        (ErrorKind::StaleRead, -32004),
        (ErrorKind::ValidationFailed, -32005),
        (ErrorKind::BindDenied, -32006),
        (ErrorKind::Conflict, -32007),
        (ErrorKind::Unavailable, -32008),
        (ErrorKind::LimitExceeded, -32009),
        (ErrorKind::CommandFailed, -32010),
        (ErrorKind::Unauthorized, -32011),
        (ErrorKind::LockViolation, -32012),
        (ErrorKind::Io, -32013),
        (ErrorKind::InvalidInput, -32014),
    ];

    #[test]
    fn codes_match_the_spec_table() {
        for (kind, code) in WIRE_KINDS {
            assert_eq!(kind.code(), *code, "{kind}");
        }
    }

    #[test]
    fn kind_spelling_matches_serde() {
        for (kind, _) in WIRE_KINDS {
            let json = serde_json::to_value(kind).unwrap();
            assert_eq!(json, Value::String(kind.as_str().to_string()));
        }
    }

    #[test]
    fn round_trips_with_data_fields() {
        let e = HelperError::schema("path", "bad rel path");
        let json = serde_json::to_value(&e).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"code": -32602, "message": "bad rel path",
                               "data": {"kind": "schema", "field": "path"}})
        );
        let back: HelperError = serde_json::from_value(json).unwrap();
        assert_eq!(back, e);
    }

    #[test]
    fn unknown_kind_is_kept_as_unrecognized_with_its_code() {
        let back: HelperError = serde_json::from_value(serde_json::json!(
            {"code": -32050, "message": "m", "data": {"kind": "brand_new", "x": 1}}
        ))
        .unwrap();
        assert_eq!(back.kind, ErrorKind::Unrecognized);
        assert_eq!(back.code, -32050);
        assert_eq!(back.data.get("x"), Some(&Value::from(1)));
    }

    #[test]
    fn a_data_field_cannot_shadow_kind() {
        let e = HelperError::internal("x").with("kind", "denied");
        let json = serde_json::to_value(&e).unwrap();
        assert_eq!(json["data"]["kind"], "internal");
    }
}
