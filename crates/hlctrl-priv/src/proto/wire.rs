//! JSON-RPC 2.0 messages (§4.1).
//!
//! Decoding is strict and fails closed: a batch, a non-object, a wrong
//! `jsonrpc`, a non-integer id, a non-object `params` or an unknown member is
//! refused, never repaired. Every failure is a [`HelperError`] the helper can
//! send back, together with the request id when one could be read.

use serde_json::{Map, Value};

use super::error::{ErrorKind, HelperError};

/// The only `jsonrpc` value accepted or sent.
pub const JSONRPC_VERSION: &str = "2.0";

/// A request id. Ids are integers, unique within a connection (§4.1).
pub type RequestId = u64;

/// A request: a method call that expects a response.
#[derive(Debug, Clone, PartialEq)]
pub struct Request {
    pub id: RequestId,
    pub method: String,
    pub params: Option<Map<String, Value>>,
}

/// A notification: a message with no id, which gets no response. In this
/// protocol only `stream.data` and `stream.end` are notifications.
#[derive(Debug, Clone, PartialEq)]
pub struct Notification {
    pub method: String,
    pub params: Option<Map<String, Value>>,
}

/// A message the helper reads from the client.
#[derive(Debug, Clone, PartialEq)]
pub enum ClientMessage {
    Request(Request),
    Notification(Notification),
}

/// A response: exactly one of a result or an error. `id` is `None` (`null` on
/// the wire) only when the request's id could not be read, or when the helper
/// refuses the connection before reading a request (§3.4, §5.4).
#[derive(Debug, Clone, PartialEq)]
pub struct Response {
    pub id: Option<RequestId>,
    pub outcome: Result<Value, HelperError>,
}

/// A message the client reads from the helper.
#[derive(Debug, Clone, PartialEq)]
pub enum ServerMessage {
    Response(Response),
    Notification(Notification),
}

/// A decode failure, carrying the request id when it could be read so the
/// error response can echo it.
#[derive(Debug, Clone, PartialEq)]
pub struct DecodeError {
    pub id: Option<RequestId>,
    pub error: HelperError,
}

fn object_of(line: &[u8]) -> Result<Map<String, Value>, DecodeError> {
    let fail = |error| DecodeError { id: None, error };
    let value: Value = serde_json::from_slice(line)
        .map_err(|e| fail(HelperError::parse_error(format!("malformed JSON: {e}"))))?;
    match value {
        Value::Object(map) => Ok(map),
        Value::Array(_) => Err(fail(HelperError::invalid_request(
            "batch requests are not supported",
        ))),
        _ => Err(fail(HelperError::invalid_request(
            "a message must be a JSON object",
        ))),
    }
}

fn check_version(obj: &Map<String, Value>) -> Result<(), HelperError> {
    match obj.get("jsonrpc") {
        Some(Value::String(v)) if v == JSONRPC_VERSION => Ok(()),
        _ => Err(HelperError::invalid_request("\"jsonrpc\" must be \"2.0\"")),
    }
}

fn check_members(obj: &Map<String, Value>, allowed: &[&str]) -> Result<(), HelperError> {
    match obj.keys().find(|k| !allowed.contains(&k.as_str())) {
        Some(k) => Err(HelperError::invalid_request(format!(
            "unexpected member {k:?}"
        ))),
        None => Ok(()),
    }
}

fn take_params(obj: &mut Map<String, Value>) -> Result<Option<Map<String, Value>>, HelperError> {
    match obj.remove("params") {
        None => Ok(None),
        Some(Value::Object(p)) => Ok(Some(p)),
        Some(_) => Err(HelperError::invalid_request("\"params\" must be an object")),
    }
}

fn take_method(obj: &mut Map<String, Value>) -> Result<String, HelperError> {
    match obj.remove("method") {
        Some(Value::String(m)) => Ok(m),
        _ => Err(HelperError::invalid_request("\"method\" must be a string")),
    }
}

/// Decode one line from the client.
///
/// # Errors
///
/// `parse_error` for malformed JSON; `invalid_request` for anything that is
/// not a single JSON-RPC 2.0 request or notification in this protocol's
/// shape.
pub fn decode_client_message(line: &[u8]) -> Result<ClientMessage, DecodeError> {
    let mut obj = object_of(line)?;
    let id = match obj.get("id") {
        None => None,
        Some(v) => match v.as_u64() {
            Some(id) => Some(id),
            None => {
                return Err(DecodeError {
                    id: None,
                    error: HelperError::invalid_request("\"id\" must be a non-negative integer"),
                });
            }
        },
    };
    let fail = |error| DecodeError { id, error };
    check_version(&obj).map_err(fail)?;
    check_members(&obj, &["jsonrpc", "id", "method", "params"]).map_err(fail)?;
    let method = take_method(&mut obj).map_err(fail)?;
    let params = take_params(&mut obj).map_err(fail)?;
    Ok(match id {
        Some(id) => ClientMessage::Request(Request { id, method, params }),
        None => ClientMessage::Notification(Notification { method, params }),
    })
}

/// Decode one line from the helper.
///
/// # Errors
///
/// A `protocol` [`HelperError`] for anything that is not a response or a
/// notification in this protocol's shape.
pub fn decode_server_message(line: &[u8]) -> Result<ServerMessage, HelperError> {
    let protocol = |m: String| HelperError::new(ErrorKind::Protocol, m);
    let mut obj = object_of(line).map_err(|e| protocol(e.error.message))?;
    check_version(&obj).map_err(|e| protocol(e.message))?;
    if obj.contains_key("method") {
        if obj.contains_key("id") {
            return Err(protocol("the helper sent a request".to_string()));
        }
        check_members(&obj, &["jsonrpc", "method", "params"]).map_err(|e| protocol(e.message))?;
        let method = take_method(&mut obj).map_err(|e| protocol(e.message))?;
        let params = take_params(&mut obj).map_err(|e| protocol(e.message))?;
        return Ok(ServerMessage::Notification(Notification { method, params }));
    }
    check_members(&obj, &["jsonrpc", "id", "result", "error"]).map_err(|e| protocol(e.message))?;
    let id = match obj.remove("id") {
        Some(Value::Null) => None,
        Some(v) => Some(
            v.as_u64()
                .ok_or_else(|| protocol("response id is not an integer".to_string()))?,
        ),
        None => return Err(protocol("response has no id".to_string())),
    };
    let outcome = match (obj.remove("result"), obj.remove("error")) {
        (Some(result), None) => Ok(result),
        (None, Some(error)) => Err(serde_json::from_value::<HelperError>(error)
            .map_err(|e| protocol(format!("malformed error object: {e}")))?),
        _ => {
            return Err(protocol(
                "a response must carry exactly one of result and error".to_string(),
            ));
        }
    };
    Ok(ServerMessage::Response(Response { id, outcome }))
}

fn encode(obj: Map<String, Value>) -> Vec<u8> {
    // serde_json's compact form never contains a raw newline: control
    // characters inside strings are escaped.
    let mut out = serde_json::to_vec(&Value::Object(obj)).unwrap_or_default();
    out.push(b'\n');
    out
}

fn envelope() -> Map<String, Value> {
    let mut obj = Map::new();
    obj.insert("jsonrpc".into(), JSONRPC_VERSION.into());
    obj
}

impl Request {
    /// The request as one NDJSON line, `\n` included.
    pub fn to_line(&self) -> Vec<u8> {
        let mut obj = envelope();
        obj.insert("id".into(), self.id.into());
        obj.insert("method".into(), self.method.clone().into());
        if let Some(p) = &self.params {
            obj.insert("params".into(), Value::Object(p.clone()));
        }
        encode(obj)
    }
}

impl Notification {
    /// The notification as one NDJSON line, `\n` included.
    pub fn to_line(&self) -> Vec<u8> {
        let mut obj = envelope();
        obj.insert("method".into(), self.method.clone().into());
        if let Some(p) = &self.params {
            obj.insert("params".into(), Value::Object(p.clone()));
        }
        encode(obj)
    }
}

impl Response {
    /// The response as one NDJSON line, `\n` included.
    pub fn to_line(&self) -> Vec<u8> {
        let mut obj = envelope();
        obj.insert("id".into(), self.id.map_or(Value::Null, Value::from));
        match &self.outcome {
            Ok(v) => {
                obj.insert("result".into(), v.clone());
            }
            Err(e) => {
                let e = serde_json::to_value(e).unwrap_or(Value::Null);
                obj.insert("error".into(), e);
            }
        }
        encode(obj)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_err(line: &str) -> DecodeError {
        decode_client_message(line.as_bytes()).unwrap_err()
    }

    #[test]
    fn decodes_a_request() {
        let m =
            decode_client_message(br#"{"jsonrpc":"2.0","id":7,"method":"meta.hello","params":{}}"#)
                .unwrap();
        assert_eq!(
            m,
            ClientMessage::Request(Request {
                id: 7,
                method: "meta.hello".into(),
                params: Some(Map::new()),
            })
        );
    }

    #[test]
    fn decodes_a_notification() {
        let m = decode_client_message(br#"{"jsonrpc":"2.0","method":"stream.end"}"#).unwrap();
        assert!(matches!(m, ClientMessage::Notification(n) if n.method == "stream.end"));
    }

    #[test]
    fn malformed_json_is_parse_error() {
        for bad in ["{", "", "nul", "{\"jsonrpc\":\"2.0\",}", "\u{feff}{}"] {
            let e = decode_err(bad);
            assert_eq!(e.error.kind, ErrorKind::ParseError, "{bad:?}");
            assert_eq!(e.id, None);
        }
    }

    #[test]
    fn batch_is_invalid_request() {
        let e = decode_err(r#"[{"jsonrpc":"2.0","id":1,"method":"meta.hello"}]"#);
        assert_eq!(e.error.kind, ErrorKind::InvalidRequest);
        assert_eq!(e.error.code, -32600);
    }

    #[test]
    fn wrong_version_is_invalid_request_and_keeps_the_id() {
        for v in [r#""1.0""#, "2.0", "null", r#""2.0 ""#] {
            let e = decode_err(&format!(
                r#"{{"jsonrpc":{v},"id":3,"method":"meta.hello"}}"#
            ));
            assert_eq!(e.error.kind, ErrorKind::InvalidRequest, "{v}");
            assert_eq!(e.id, Some(3));
        }
        let e = decode_err(r#"{"id":3,"method":"meta.hello"}"#);
        assert_eq!(e.error.kind, ErrorKind::InvalidRequest);
    }

    #[test]
    fn non_integer_ids_are_refused() {
        for id in [r#""1""#, "-1", "1.5", "null", "[]"] {
            let e = decode_err(&format!(
                r#"{{"jsonrpc":"2.0","id":{id},"method":"meta.hello"}}"#
            ));
            assert_eq!(e.error.kind, ErrorKind::InvalidRequest, "{id}");
            assert_eq!(e.id, None);
        }
    }

    #[test]
    fn shape_violations_are_invalid_request() {
        for bad in [
            r#"{"jsonrpc":"2.0","id":1}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":5}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"meta.hello","params":[]}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"meta.hello","params":"x"}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"meta.hello","extra":true}"#,
            r#"42"#,
            r#""meta.hello""#,
        ] {
            assert_eq!(
                decode_err(bad).error.kind,
                ErrorKind::InvalidRequest,
                "{bad}"
            );
        }
    }

    #[test]
    fn response_round_trips() {
        for outcome in [
            Ok(serde_json::json!({"exit_code": 0})),
            Err(HelperError::unsupported_operation("zfs.pools")),
        ] {
            let r = Response {
                id: Some(9),
                outcome,
            };
            let line = r.to_line();
            assert_eq!(line.iter().filter(|b| **b == b'\n').count(), 1);
            let back = decode_server_message(&line[..line.len() - 1]).unwrap();
            assert_eq!(back, ServerMessage::Response(r));
        }
    }

    #[test]
    fn null_id_response_round_trips() {
        let r = Response {
            id: None,
            outcome: Err(HelperError::unauthorized(1234)),
        };
        let line = r.to_line();
        assert!(String::from_utf8_lossy(&line).contains(r#""id":null"#));
        assert_eq!(
            decode_server_message(&line[..line.len() - 1]).unwrap(),
            ServerMessage::Response(r)
        );
    }

    #[test]
    fn encoded_lines_never_contain_a_raw_newline() {
        let n = Notification {
            method: "stream.data".into(),
            params: Some(
                serde_json::json!({"text": "a\nb\r\n"})
                    .as_object()
                    .unwrap()
                    .clone(),
            ),
        };
        let line = n.to_line();
        assert_eq!(line.iter().filter(|b| **b == b'\n').count(), 1);
        assert_eq!(line.last(), Some(&b'\n'));
    }

    #[test]
    fn server_message_must_have_exactly_one_outcome() {
        for bad in [
            r#"{"jsonrpc":"2.0","id":1}"#,
            r#"{"jsonrpc":"2.0","id":1,"result":1,"error":{"code":1,"message":"","data":{"kind":"io"}}}"#,
            r#"{"jsonrpc":"2.0","result":1}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"x"}"#,
        ] {
            let e = decode_server_message(bad.as_bytes()).unwrap_err();
            assert_eq!(e.kind, ErrorKind::Protocol, "{bad}");
        }
    }
}
