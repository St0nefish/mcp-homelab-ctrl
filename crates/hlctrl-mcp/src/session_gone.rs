//! Answers a request for an ended session with `404`, as MCP requires.
//!
//! rmcp's session manager ends a session in two steps: the session worker quits
//! (idle time, see [`crate::keepalive`], or the client going away) and, only after the
//! service has drained the responses still in flight (up to five seconds), the
//! session is removed from the manager's map. A request that names the session
//! in between passes rmcp's "is the session known" check, reaches the dead
//! worker and is answered `500 Encounter an error when get session: … Session
//! service terminated`. The MCP specification gives a client one way to learn that a
//! session is over, a `404`, and a client that gets a `500` instead treats the
//! call as a transport failure rather than starting a new session.
//!
//! [`dead_session_is_gone`] turns exactly that answer into the `404` rmcp gives a
//! session it no longer knows. Every other response passes through untouched; only a
//! `500` to a request that carries a session id is read, and at most
//! [`PEEK_LIMIT`] bytes of it.

use axum::body::Body;
use axum::extract::Request;
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use tracing::info;

/// The request header that names a session.
pub const SESSION_HEADER: &str = "mcp-session-id";

/// The session id in `headers`, if any.
pub fn session_of(headers: &axum::http::HeaderMap) -> Option<String> {
    headers
        .get(SESSION_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

/// What rmcp's `500` body says about a session whose worker has quit (its
/// `SessionError::SessionServiceTerminated`). A test pins it against the rmcp
/// in use, so an upgrade that rewords it fails the build instead of quietly
/// bringing the `500` back.
const DEAD_SESSION: &[u8] = b"Session service terminated";

/// The body of the `404` rmcp itself answers for a session it does not know.
const NOT_FOUND: &str = "Not Found: Session not found";

/// How much of a `500` body is read to recognise [`DEAD_SESSION`]. rmcp's is a
/// one-line message.
const PEEK_LIMIT: usize = 1024;

/// Middleware: a `500` that says the request's session has ended becomes `404`.
pub async fn dead_session_is_gone(req: Request, next: Next) -> Response {
    let session = session_of(req.headers());
    let method = req.method().clone();
    let response = next.run(req).await;
    let Some(session) = session else {
        return response;
    };
    if response.status() != StatusCode::INTERNAL_SERVER_ERROR {
        return response;
    }
    let (parts, body) = response.into_parts();
    match axum::body::to_bytes(body, PEEK_LIMIT).await {
        Ok(bytes) if bytes.windows(DEAD_SESSION.len()).any(|w| w == DEAD_SESSION) => {
            info!(
                session = %session,
                %method,
                "request for an ended session, answering 404 so the client starts a new one"
            );
            (StatusCode::NOT_FOUND, NOT_FOUND).into_response()
        }
        Ok(bytes) => Response::from_parts(parts, Body::from(bytes)),
        // A `500` body longer than the limit is not rmcp's one-liner; the
        // status is kept, the body cannot be, so its length goes with it.
        Err(_) => {
            let mut response = Response::from_parts(parts, Body::empty());
            response
                .headers_mut()
                .remove(axum::http::header::CONTENT_LENGTH);
            response
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use axum::Router;
    use axum::routing::any;
    use rmcp::model::{CallToolRequestParams, CallToolResult, ContentBlock};
    use rmcp::service::{RequestContext, RoleServer};
    use rmcp::transport::{StreamableHttpServerConfig, StreamableHttpService};
    use serde_json::{Value, json};

    use super::*;
    use crate::keepalive;

    /// A server whose one tool takes `hold` to answer.
    #[derive(Clone)]
    struct Slow {
        hold: Duration,
    }

    impl rmcp::ServerHandler for Slow {
        async fn call_tool(
            &self,
            _request: CallToolRequestParams,
            _context: RequestContext<RoleServer>,
        ) -> Result<rmcp::model::CallToolResponse, rmcp::ErrorData> {
            tokio::time::sleep(self.hold).await;
            Ok(CallToolResult::success(vec![ContentBlock::text("done")]).into())
        }
    }

    async fn post(
        client: &reqwest::Client,
        url: &str,
        session: Option<&str>,
        body: Value,
    ) -> reqwest::Response {
        let mut req = client
            .post(url)
            .header("Accept", "application/json, text/event-stream")
            .header("Content-Type", "application/json")
            .body(body.to_string());
        if let Some(session) = session {
            req = req.header(SESSION_HEADER, session);
        }
        req.send().await.expect("POST")
    }

    fn call(id: u64) -> Value {
        json!({"jsonrpc": "2.0", "id": id, "method": "tools/call",
               "params": {"name": "slow", "arguments": {}}})
    }

    /// Serve `Slow` (its tool holds for six seconds; sessions idle out after
    /// two) with or without [`dead_session_is_gone`], open a session, start one
    /// call and, while the session has ended but the call still holds the
    /// service open, send a second request on it. Returns that request's
    /// status and body.
    async fn second_request_after_expiry(with_middleware: bool) -> (StatusCode, String) {
        let service = StreamableHttpService::new(
            move || {
                Ok(Slow {
                    hold: Duration::from_secs(6),
                })
            },
            Arc::new(keepalive::session_manager(Duration::from_secs(2))),
            StreamableHttpServerConfig::default().disable_allowed_hosts(),
        );
        let mut app = Router::new().fallback_service(service);
        if with_middleware {
            // The wiring the server uses, not the layer on its own.
            app = crate::session_gone_router(app);
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}/mcp", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move { axum::serve(listener, app).await });

        let client = reqwest::Client::new();
        let init = post(
            &client,
            &url,
            None,
            json!({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                   "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                              "clientInfo": {"name": "test", "version": "0"}}}),
        )
        .await;
        let session = init
            .headers()
            .get(SESSION_HEADER)
            .expect("session id")
            .to_str()
            .expect("ASCII")
            .to_string();
        init.text().await.expect("initialize body");
        let done = post(
            &client,
            &url,
            Some(&session),
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        )
        .await;
        assert_eq!(done.status(), reqwest::StatusCode::ACCEPTED);

        // The first call outlasts the idle time without sending the worker
        // anything, so the session ends under it.
        let first = {
            let (client, url, session) = (client.clone(), url.clone(), session.clone());
            tokio::spawn(async move {
                let r = post(&client, &url, Some(&session), call(1)).await;
                r.text().await
            })
        };
        tokio::time::sleep(Duration::from_millis(3200)).await;
        let second = post(&client, &url, Some(&session), call(2)).await;
        let status = StatusCode::from_u16(second.status().as_u16()).expect("status");
        let body = second.text().await.expect("body");
        first.abort();
        server.abort();
        (status, body)
    }

    /// The failure this module exists for. Pins rmcp's behaviour: a request
    /// that arrives after the session worker has quit, while the service is
    /// still draining, is answered `500`. If an rmcp upgrade makes this fail,
    /// the window is gone or its answer changed, and the middleware may no
    /// longer be needed.
    #[tokio::test]
    async fn without_the_middleware_a_request_for_an_ended_session_gets_500() {
        let (status, body) = second_request_after_expiry(false).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert!(
            body.as_bytes()
                .windows(DEAD_SESSION.len())
                .any(|w| w == DEAD_SESSION),
            "rmcp reworded its answer: {body}"
        );
    }

    /// With the middleware the same request is told the session is gone.
    #[tokio::test]
    async fn with_the_middleware_it_gets_404() {
        let (status, body) = second_request_after_expiry(true).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
        assert_eq!(body, NOT_FOUND);
    }

    async fn through(
        status: StatusCode,
        body: &'static str,
        session: bool,
    ) -> (StatusCode, String) {
        let app = Router::new()
            .route("/", any(move || async move { (status, body) }))
            .layer(axum::middleware::from_fn(dead_session_is_gone));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}/", listener.local_addr().expect("addr"));
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let mut req = reqwest::Client::new().get(url);
        if session {
            req = req.header(SESSION_HEADER, "abc");
        }
        let response = req.send().await.expect("GET");
        let status = StatusCode::from_u16(response.status().as_u16()).expect("status");
        let body = response.text().await.expect("body");
        server.abort();
        (status, body)
    }

    /// Only rmcp's dead-session answer changes. Another `500`, the same words
    /// without a session id on the request, and every other status pass as
    /// they were.
    #[tokio::test]
    async fn other_responses_are_left_alone() {
        let dead = "Encounter an error when get session: Session error: Session service terminated";
        assert_eq!(
            through(StatusCode::INTERNAL_SERVER_ERROR, "boom", true).await,
            (StatusCode::INTERNAL_SERVER_ERROR, "boom".to_string())
        );
        assert_eq!(
            through(StatusCode::INTERNAL_SERVER_ERROR, dead, false).await,
            (StatusCode::INTERNAL_SERVER_ERROR, dead.to_string())
        );
        assert_eq!(
            through(StatusCode::BAD_GATEWAY, dead, true).await,
            (StatusCode::BAD_GATEWAY, dead.to_string())
        );
        assert_eq!(
            through(StatusCode::INTERNAL_SERVER_ERROR, dead, true).await,
            (StatusCode::NOT_FOUND, NOT_FOUND.to_string())
        );
    }
}
