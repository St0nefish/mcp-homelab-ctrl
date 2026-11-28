//! The proposal dispatcher: one tool call made by this server itself, as a
//! given principal and in a given [`ProposalMode`], through the same
//! `StreamableHttpService` and [`rmcp::ServerHandler::call_tool`] a client's
//! call goes through.
//!
//! The call is a stateless 2026-07-28 `tools/call` request, sent to the
//! service with `tower::ServiceExt::oneshot`, never over a socket. The
//! principal and the mode ride in the request's HTTP extensions, where
//! `/mcp/grant`'s own middleware puts a grant's principal: the mode can be
//! set there by this module alone, since no client controls a request's
//! extensions (`crate::approval::mode_from_context`). Everything `call_tool`
//! does to a client's call (the tool's visibility, the grant's changelog and
//! reason refusals, the tool's own resolution and authorization, the audit
//! row) is done to this one.
//!
//! The service built here is the production service's twin: the same
//! server, the same stateless configuration, minus the `Host` check (a
//! request built in-process has no DNS name to rebind) and the HTTP layers
//! of the route (authentication, body limit, tracing), which concern a
//! request from a network.

use std::sync::Arc;

use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::{StreamableHttpServerConfig, StreamableHttpService};
use serde_json::{Map, Value, json};
use tower::ServiceExt;

use crate::HomelabServer;
use crate::approval::ProposalMode;
use crate::principal::Principal;

/// The protocol revision the dispatcher speaks.
pub const PROTOCOL: &str = "2026-07-28";

/// The `clientInfo.name` a dispatched call declares.
pub const CLIENT_NAME: &str = "hlctrl-proposals";

/// What the service answered.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    /// The tool ran (or refused) and answered with its body.
    Answered { body: Value, is_error: bool },
    /// The service refused the request before any tool ran (a JSON-RPC
    /// error: an unknown or hidden tool, invalid arguments).
    Rejected { error: Value },
}

/// The dispatch itself failed: the service answered nothing a tool call
/// result can be read from.
#[derive(Debug, thiserror::Error)]
pub enum DispatchError {
    #[error("the dispatched request could not be built: {0}")]
    Build(#[from] axum::http::Error),
    #[error("the service answered HTTP {status}: {body}")]
    Status { status: StatusCode, body: String },
    #[error("the service's answer could not be read: {0}")]
    Body(String),
    #[error("the service's answer is not a JSON-RPC response: {0}")]
    Malformed(String),
}

/// The request `_meta` a dispatched call declares: the revision and a client
/// with no capabilities (it can answer no elicitation).
fn meta() -> Value {
    json!({
        "io.modelcontextprotocol/protocolVersion": PROTOCOL,
        "io.modelcontextprotocol/clientInfo": {"name": CLIENT_NAME, "version": env!("CARGO_PKG_VERSION")},
        "io.modelcontextprotocol/clientCapabilities": {},
    })
}

/// The JSON-RPC message of a response body: a JSON body, or the SSE event
/// that carries the response.
fn message(text: &str) -> Result<Value, DispatchError> {
    if text.trim_start().starts_with('{') {
        return serde_json::from_str(text).map_err(|e| DispatchError::Malformed(e.to_string()));
    }
    text.lines()
        .filter_map(|l| l.strip_prefix("data:"))
        .filter_map(|d| serde_json::from_str::<Value>(d.trim_start()).ok())
        .find(|m| m.get("id").is_some())
        .ok_or_else(|| DispatchError::Malformed("no response event in the stream".to_string()))
}

/// The tool's own body in a `tools/call` result: its structured content, or
/// the JSON of its first text block.
fn tool_body(result: &Value) -> Result<Value, DispatchError> {
    if let Some(v) = result.get("structuredContent") {
        return Ok(v.clone());
    }
    let text = result["content"][0]["text"]
        .as_str()
        .ok_or_else(|| DispatchError::Malformed("the result has no body".to_string()))?;
    serde_json::from_str(text).map_err(|e| DispatchError::Malformed(e.to_string()))
}

/// Call `tool` with `arguments` as `principal`, in `mode`.
pub async fn dispatch(
    server: &HomelabServer,
    principal: Principal,
    tool: &str,
    arguments: Map<String, Value>,
    mode: ProposalMode,
) -> Result<Outcome, DispatchError> {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments, "_meta": meta()},
    });
    let mut req = Request::builder()
        .method("POST")
        .uri("http://localhost/mcp")
        .header(header::HOST, "localhost")
        .header(header::ACCEPT, "application/json, text/event-stream")
        .header(header::CONTENT_TYPE, "application/json")
        .header("MCP-Protocol-Version", PROTOCOL)
        .header("Mcp-Method", "tools/call")
        .header("Mcp-Name", tool)
        .body(axum::body::Body::from(body.to_string()))?;
    req.extensions_mut().insert(principal);
    req.extensions_mut().insert(mode);
    let server = server.clone();
    let service = StreamableHttpService::new(
        move || Ok(server.clone()),
        Arc::new(NeverSessionManager::default()),
        StreamableHttpServerConfig::default()
            .with_legacy_session_mode(false)
            .with_stateless_protocol_metadata_required(true)
            .with_json_response(true)
            .disable_allowed_hosts(),
    );
    let resp = match service.oneshot(req).await {
        Ok(r) => r,
        Err(never) => match never {},
    };
    let status = resp.status();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .map_err(|e| DispatchError::Body(e.to_string()))?
        .to_bytes();
    let text = String::from_utf8_lossy(&bytes);
    if !status.is_success() {
        return Err(DispatchError::Status {
            status,
            body: text.into_owned(),
        });
    }
    let msg = message(&text)?;
    if let Some(error) = msg.get("error") {
        return Ok(Outcome::Rejected {
            error: error.clone(),
        });
    }
    let result = msg
        .get("result")
        .ok_or_else(|| DispatchError::Malformed("neither result nor error".to_string()))?;
    Ok(Outcome::Answered {
        body: tool_body(result)?,
        is_error: result.get("isError").and_then(Value::as_bool) == Some(true),
    })
}
