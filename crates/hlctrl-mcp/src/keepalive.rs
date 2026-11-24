//! Keeps an MCP session alive while a tool call is in flight.
//!
//! The streamable-HTTP session worker (rmcp's `LocalSessionManager`) ends a
//! session after [`SESSION_IDLE`] without an event from the HTTP service or
//! from a handler. The SSE comments [`crate::SSE_KEEP_ALIVE`] writes are made
//! below that layer and do not count. A call that runs longer than the idle
//! time without sending the worker anything (every tool but a `homelab_compose`
//! run whose client sent a progress token, see [`crate::progress`]) therefore
//! loses its session: the response stream ends and the answer is dropped,
//! although the operation finishes. The client reports a dropped transport.
//!
//! [`InFlight`] is held for the length of a call. While it lives it sends the
//! client a `ping` every [`INTERVAL`]. MCP allows either side to ping at any
//! time, and a client has to answer; the answer is not needed here, the send
//! itself is the event the worker counts. A ping that is not answered within
//! one interval is given up on, so a silent client costs one pending request,
//! never a stuck task.
//!
//! Only a session needs it. A 2026-07-28 request has no session to end, and
//! its client refuses a request from the server, so `call_tool` holds no
//! [`InFlight`] for one.

use std::time::Duration;

use rmcp::model::{PingRequest, ServerRequest};
use rmcp::service::{Peer, PeerRequestOptions, RoleServer};
use rmcp::transport::streamable_http_server::session::local::LocalSessionManager;
use tokio::task::JoinHandle;
use tracing::debug;

/// How long a session may see no traffic before the server ends it. rmcp's own
/// default, named here because [`InFlight`] is sized against it.
pub const SESSION_IDLE: Duration = Duration::from_secs(300);

/// How often a call in flight pings its client. Far below [`SESSION_IDLE`], so
/// a few lost or late pings still keep the session.
pub const INTERVAL: Duration = Duration::from_secs(15);

// A ping is sent one interval after the last and waits up to one interval for
// its answer, so two intervals can pass between pings; that must stay well
// under the idle time.
const _: () = assert!(INTERVAL.as_secs() * 4 <= SESSION_IDLE.as_secs());

/// A session manager whose sessions end after `idle` without traffic.
pub fn session_manager(idle: Duration) -> LocalSessionManager {
    // Both types are non-exhaustive: start from the default and set the field.
    let mut manager = LocalSessionManager::default();
    manager.session_config.keep_alive = Some(idle);
    manager
}

/// The pings of one tool call; they stop when this is dropped.
pub struct InFlight {
    task: JoinHandle<()>,
}

impl InFlight {
    /// Ping `peer` every [`INTERVAL`] until the returned guard is dropped.
    pub fn start(peer: Peer<RoleServer>) -> Self {
        Self::start_every(peer, INTERVAL)
    }

    /// [`start`](Self::start) with another interval.
    pub fn start_every(peer: Peer<RoleServer>, interval: Duration) -> Self {
        let task = tokio::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                // The request's own timeout, not a dropped future: rmcp then
                // cancels the request toward the client (MCP's way to give up
                // on one) instead of leaving it pending.
                let ping = ServerRequest::PingRequest(PingRequest::default());
                let options = PeerRequestOptions::with_timeout(interval);
                let sent = peer.send_request_with_option(ping, options).await;
                let answer = match sent {
                    Ok(handle) => handle.await_response().await,
                    Err(error) => Err(error),
                };
                if let Err(error) = answer {
                    debug!(%error, "keep-alive ping not answered");
                }
            }
        });
        Self { task }
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use axum::Router;
    use rmcp::model::{CallToolRequestParams, CallToolResult, ContentBlock};
    use rmcp::service::RequestContext;
    use rmcp::transport::{StreamableHttpServerConfig, StreamableHttpService};
    use serde_json::{Value, json};

    use super::*;

    /// A server whose one tool takes `hold` to answer, with or without the
    /// session being kept alive meanwhile.
    #[derive(Clone)]
    struct Slow {
        hold: Duration,
        keep_alive: Option<Duration>,
    }

    impl rmcp::ServerHandler for Slow {
        async fn call_tool(
            &self,
            _request: CallToolRequestParams,
            context: RequestContext<RoleServer>,
        ) -> Result<rmcp::model::CallToolResponse, rmcp::ErrorData> {
            let _held = self
                .keep_alive
                .map(|every| InFlight::start_every(context.peer.clone(), every));
            tokio::time::sleep(self.hold).await;
            Ok(CallToolResult::success(vec![ContentBlock::text("done")]).into())
        }
    }

    /// The JSON-RPC messages of an SSE body.
    fn sse_messages(body: &str) -> Vec<Value> {
        body.lines()
            .filter_map(|l| l.strip_prefix("data:"))
            .filter_map(|d| serde_json::from_str(d.trim_start()).ok())
            .collect()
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
            req = req.header("Mcp-Session-Id", session);
        }
        req.send().await.expect("POST")
    }

    /// Serve `slow` on a session manager that idles out after `idle`, open a
    /// session, call the tool once, and return the messages that came back
    /// on the call's response stream.
    async fn call_slow(slow: Slow, idle: Duration) -> Vec<Value> {
        let service = StreamableHttpService::new(
            move || Ok(slow.clone()),
            Arc::new(session_manager(idle)),
            StreamableHttpServerConfig::default().disable_allowed_hosts(),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let url = format!("http://{}/mcp", listener.local_addr().expect("addr"));
        let app = Router::new().fallback_service(service);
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
            .get("mcp-session-id")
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

        let call = post(
            &client,
            &url,
            Some(&session),
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                   "params": {"name": "slow", "arguments": {}}}),
        )
        .await;
        let body = tokio::time::timeout(Duration::from_secs(20), call.text())
            .await
            .expect("the response stream ends")
            .expect("body");
        server.abort();
        sse_messages(&body)
    }

    fn answered(messages: &[Value]) -> bool {
        messages
            .iter()
            .any(|m| m["id"] == 1 && m["result"]["content"][0]["text"] == "done")
    }

    /// The failure this module exists for: a call that outlasts the session's
    /// idle time and sends the worker nothing loses its answer. Pins rmcp's
    /// behaviour, so the positive test below proves something: if an rmcp
    /// upgrade makes this fail, the idle accounting changed and [`InFlight`]
    /// may no longer be needed.
    #[tokio::test]
    async fn a_silent_call_longer_than_the_idle_time_loses_its_answer() {
        let slow = Slow {
            hold: Duration::from_secs(3),
            keep_alive: None,
        };
        let messages = call_slow(slow, Duration::from_secs(1)).await;
        assert!(!answered(&messages), "{messages:?}");
    }

    /// With [`InFlight`] held, the same call is answered.
    #[tokio::test]
    async fn a_call_that_pings_is_answered_after_the_idle_time() {
        let slow = Slow {
            hold: Duration::from_secs(3),
            keep_alive: Some(Duration::from_millis(200)),
        };
        let messages = call_slow(slow, Duration::from_secs(1)).await;
        assert!(answered(&messages), "{messages:?}");
    }

    /// The pings stop with the guard: a task that outlives its call would keep
    /// every finished call's session from ever idling out.
    #[tokio::test]
    async fn pings_stop_when_the_guard_is_dropped() {
        // A guard over a task that never ends on its own.
        let task = tokio::spawn(std::future::pending::<()>());
        let handle = task.abort_handle();
        drop(InFlight { task });
        tokio::task::yield_now().await;
        assert!(handle.is_finished());
    }
}
