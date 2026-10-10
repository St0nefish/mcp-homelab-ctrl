//! Streams (§4.3): `stream.data` and `stream.end` notifications.
//!
//! Stream ids are fixed per op: [`STREAM_IN`] carries payload into the helper,
//! [`STREAM_OUT`] content or stdout out of it, [`STREAM_ERR`] stderr. Each
//! chunk's `data` is base64 and decodes to at most
//! [`limits::STREAM_CHUNK`](super::frame::limits::STREAM_CHUNK) bytes. An
//! input stream is declared in the request ([`StreamIn`]) with its exact
//! length and sha256, and [`StreamAccumulator`] holds a received stream to
//! that declaration.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use super::error::HelperError;
use super::frame::limits;
use super::wire::{Notification, RequestId};

/// Stream 0: payload into the helper (content, stdin).
pub const STREAM_IN: u8 = 0;
/// Stream 1: content or stdout out of the helper.
pub const STREAM_OUT: u8 = 1;
/// Stream 2: stderr out of the helper.
pub const STREAM_ERR: u8 = 2;

/// Notification method carrying one chunk.
pub const STREAM_DATA: &str = "stream.data";
/// Notification method ending an input stream.
pub const STREAM_END: &str = "stream.end";

/// The longest base64 text that can decode to at most one chunk. Checked
/// before decoding, so an oversize chunk is refused without allocating it.
const MAX_CHUNK_B64: usize = limits::STREAM_CHUNK.div_ceil(3) * 4;

/// A lowercase hex sha256 digest: exactly 64 characters of `[0-9a-f]`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "String", into = "String")]
pub struct Sha256Hex(String);

impl Sha256Hex {
    /// The digest of `bytes`.
    pub fn of(bytes: &[u8]) -> Self {
        Self::from_digest(&Sha256::digest(bytes))
    }

    fn from_digest(digest: &[u8]) -> Self {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(64);
        for b in digest {
            s.push(char::from(HEX[usize::from(b >> 4)]));
            s.push(char::from(HEX[usize::from(b & 0x0f)]));
        }
        Self(s)
    }

    /// Parse a caller-supplied digest. Uppercase is refused rather than
    /// folded: one spelling per digest.
    ///
    /// # Errors
    ///
    /// A message naming the rule, when the value is not 64 lowercase hex
    /// characters.
    pub fn parse(s: &str) -> Result<Self, String> {
        if s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            Ok(Self(s.to_string()))
        } else {
            Err("must be 64 lowercase hex characters".to_string())
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Sha256Hex {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        Self::parse(&s)
    }
}

impl From<Sha256Hex> for String {
    fn from(h: Sha256Hex) -> String {
        h.0
    }
}

impl std::fmt::Display for Sha256Hex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// An input stream's declaration inside a request's params:
/// `{"stream": 0, "length": N, "sha256": "…"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct StreamIn {
    pub stream: u8,
    pub length: u64,
    pub sha256: Sha256Hex,
}

impl StreamIn {
    /// The declaration for sending `bytes` on stream 0.
    pub fn for_bytes(bytes: &[u8]) -> Self {
        Self {
            stream: STREAM_IN,
            length: bytes.len() as u64,
            sha256: Sha256Hex::of(bytes),
        }
    }
}

/// `stream.data` params.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct StreamDataParams {
    pub id: RequestId,
    pub stream: u8,
    pub data: String,
}

/// `stream.end` params.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct StreamEndParams {
    pub id: RequestId,
    pub stream: u8,
}

/// A decoded stream notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamEvent {
    Data {
        id: RequestId,
        stream: u8,
        bytes: Vec<u8>,
    },
    End {
        id: RequestId,
        stream: u8,
    },
}

fn to_params<T: Serialize>(v: &T) -> Map<String, Value> {
    match serde_json::to_value(v) {
        Ok(Value::Object(m)) => m,
        _ => Map::new(),
    }
}

/// `stream.data` notifications for `bytes`, split into chunks of at most
/// [`limits::STREAM_CHUNK`] bytes. Empty input yields no chunk.
pub fn data_notifications(
    id: RequestId,
    stream: u8,
    bytes: &[u8],
) -> impl Iterator<Item = Notification> + '_ {
    bytes
        .chunks(limits::STREAM_CHUNK)
        .map(move |chunk| Notification {
            method: STREAM_DATA.to_string(),
            params: Some(to_params(&StreamDataParams {
                id,
                stream,
                data: B64.encode(chunk),
            })),
        })
}

/// The `stream.end` notification.
pub fn end_notification(id: RequestId, stream: u8) -> Notification {
    Notification {
        method: STREAM_END.to_string(),
        params: Some(to_params(&StreamEndParams { id, stream })),
    }
}

/// Decode a stream notification.
///
/// # Errors
///
/// `None` when `n` is not a stream notification at all. Otherwise
/// `parse_error` for a chunk that decodes to more than
/// [`limits::STREAM_CHUNK`] bytes or is not base64, and `invalid_request` for
/// params of the wrong shape. The client re-labels these as `protocol`.
pub fn decode_stream_event(n: &Notification) -> Option<Result<StreamEvent, HelperError>> {
    let params = Value::Object(n.params.clone().unwrap_or_default());
    match n.method.as_str() {
        STREAM_DATA => Some(decode_data(params)),
        STREAM_END => Some(
            serde_json::from_value::<StreamEndParams>(params)
                .map(|p| StreamEvent::End {
                    id: p.id,
                    stream: p.stream,
                })
                .map_err(|e| HelperError::invalid_request(format!("malformed stream.end: {e}"))),
        ),
        _ => None,
    }
}

fn decode_data(params: Value) -> Result<StreamEvent, HelperError> {
    let p: StreamDataParams = serde_json::from_value(params)
        .map_err(|e| HelperError::invalid_request(format!("malformed stream.data: {e}")))?;
    if p.data.len() > MAX_CHUNK_B64 {
        return Err(HelperError::parse_error(format!(
            "stream.data chunk exceeds {} decoded bytes",
            limits::STREAM_CHUNK
        )));
    }
    let bytes = B64
        .decode(p.data.as_bytes())
        .map_err(|e| HelperError::parse_error(format!("stream.data is not base64: {e}")))?;
    if bytes.len() > limits::STREAM_CHUNK {
        return Err(HelperError::parse_error(format!(
            "stream.data chunk exceeds {} decoded bytes",
            limits::STREAM_CHUNK
        )));
    }
    // An empty chunk carries nothing, and a peer could send them without end
    // to hold a stream open; every chunk must make progress.
    if bytes.is_empty() {
        return Err(HelperError::invalid_request("empty stream.data chunk"));
    }
    Ok(StreamEvent::Data {
        id: p.id,
        stream: p.stream,
        bytes,
    })
}

/// Collects an input stream and holds it to its declaration.
#[derive(Debug)]
pub struct StreamAccumulator {
    declared: StreamIn,
    buf: Vec<u8>,
    hasher: Sha256,
}

impl StreamAccumulator {
    /// Start collecting the stream `declared`, which may total at most
    /// `max_total` bytes for its op.
    ///
    /// # Errors
    ///
    /// `schema` (field `stream`) when the declaration names a stream other
    /// than [`STREAM_IN`]; `limit_exceeded` when the declared length is over
    /// `max_total`.
    pub fn new(declared: &StreamIn, max_total: u64) -> Result<Self, HelperError> {
        if declared.stream != STREAM_IN {
            return Err(HelperError::schema(
                "stream",
                format!("input streams use stream {STREAM_IN}"),
            ));
        }
        if declared.length > max_total {
            return Err(HelperError::limit_exceeded(
                "stream_in_total",
                max_total,
                declared.length,
            ));
        }
        let capacity = usize::try_from(declared.length).unwrap_or(0);
        Ok(Self {
            declared: declared.clone(),
            buf: Vec::with_capacity(capacity),
            hasher: Sha256::new(),
        })
    }

    /// Add one decoded chunk.
    ///
    /// # Errors
    ///
    /// `invalid_input` when the stream runs past its declared length.
    pub fn push(&mut self, chunk: &[u8]) -> Result<(), HelperError> {
        let total = self.buf.len() as u64 + chunk.len() as u64;
        if total > self.declared.length {
            return Err(HelperError::invalid_input(format!(
                "input stream exceeds its declared length of {} bytes",
                self.declared.length
            )));
        }
        self.hasher.update(chunk);
        self.buf.extend_from_slice(chunk);
        Ok(())
    }

    /// The stream ended: return its bytes if they match the declaration.
    ///
    /// # Errors
    ///
    /// `invalid_input` when the total or the sha256 differs from the
    /// declaration.
    pub fn finish(self) -> Result<Vec<u8>, HelperError> {
        if self.buf.len() as u64 != self.declared.length {
            return Err(HelperError::invalid_input(format!(
                "input stream ended after {} bytes; {} were declared",
                self.buf.len(),
                self.declared.length
            )));
        }
        let actual = Sha256Hex::from_digest(&self.hasher.finalize());
        if actual != self.declared.sha256 {
            return Err(HelperError::invalid_input(
                "input stream sha256 does not match its declaration",
            ));
        }
        Ok(self.buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::error::ErrorKind;

    #[test]
    fn sha256_hex_of_known_value() {
        assert_eq!(
            Sha256Hex::of(b"abc").as_str(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn sha256_hex_parse_is_strict() {
        let good = Sha256Hex::of(b"x").to_string();
        assert!(Sha256Hex::parse(&good).is_ok());
        assert!(Sha256Hex::parse(&good.to_uppercase()).is_err());
        assert!(Sha256Hex::parse(&good[1..]).is_err());
        assert!(Sha256Hex::parse(&format!("{good} ")).is_err());
    }

    #[test]
    fn chunks_round_trip_through_notifications() {
        let payload: Vec<u8> = (0..(limits::STREAM_CHUNK * 2 + 17))
            .map(|i| (i % 251) as u8)
            .collect();
        let decl = StreamIn::for_bytes(&payload);
        let mut acc = StreamAccumulator::new(&decl, limits::STREAM_IN_CONTENT).unwrap();
        let notes: Vec<_> = data_notifications(4, STREAM_IN, &payload).collect();
        assert_eq!(notes.len(), 3);
        for n in &notes {
            match decode_stream_event(n).unwrap().unwrap() {
                StreamEvent::Data { id, stream, bytes } => {
                    assert_eq!((id, stream), (4, STREAM_IN));
                    acc.push(&bytes).unwrap();
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!(acc.finish().unwrap(), payload);
    }

    #[test]
    fn empty_chunk_is_invalid_request() {
        let n = Notification {
            method: STREAM_DATA.into(),
            params: Some(to_params(&StreamDataParams {
                id: 1,
                stream: 0,
                data: String::new(),
            })),
        };
        let e = decode_stream_event(&n).unwrap().unwrap_err();
        assert_eq!(e.kind, ErrorKind::InvalidRequest);
    }

    #[test]
    fn oversize_chunk_is_parse_error() {
        let big = vec![0u8; limits::STREAM_CHUNK + 1];
        let n = Notification {
            method: STREAM_DATA.into(),
            params: Some(to_params(&StreamDataParams {
                id: 1,
                stream: 0,
                data: B64.encode(&big),
            })),
        };
        let e = decode_stream_event(&n).unwrap().unwrap_err();
        assert_eq!(e.kind, ErrorKind::ParseError);
    }

    #[test]
    fn length_and_digest_mismatches_are_invalid_input() {
        let decl = StreamIn::for_bytes(b"hello");
        let mut short = StreamAccumulator::new(&decl, 100).unwrap();
        short.push(b"hell").unwrap();
        assert_eq!(short.finish().unwrap_err().kind, ErrorKind::InvalidInput);

        let mut long = StreamAccumulator::new(&decl, 100).unwrap();
        assert_eq!(
            long.push(b"hello!").unwrap_err().kind,
            ErrorKind::InvalidInput
        );

        let mut wrong = StreamAccumulator::new(&decl, 100).unwrap();
        wrong.push(b"jello").unwrap();
        assert_eq!(wrong.finish().unwrap_err().kind, ErrorKind::InvalidInput);
    }

    #[test]
    fn declared_length_over_the_op_limit_is_refused_up_front() {
        let decl = StreamIn::for_bytes(&[0u8; 10]);
        let e = StreamAccumulator::new(&decl, 9).unwrap_err();
        assert_eq!(e.kind, ErrorKind::LimitExceeded);
    }

    #[test]
    fn declaration_on_an_output_stream_is_schema() {
        let mut decl = StreamIn::for_bytes(b"x");
        decl.stream = STREAM_OUT;
        assert_eq!(
            StreamAccumulator::new(&decl, 10).unwrap_err().kind,
            ErrorKind::Schema
        );
    }
}
