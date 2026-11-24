//! The elicitation gate: one form elicitation with the server's summary as
//! its message and one required boolean field. Only `accept` with
//! `approve: true` approves; `decline`, `cancel`, an `accept` without
//! `content` (or without a boolean `approve`, or with `false`), no answer
//! within `pending_ttl` and a transport failure all refuse. A decline, a
//! cancel and an accept that does not approve are final: no other gate is
//! tried.
//!
//! The form reaches the human two ways. In an MCP session (before
//! 2026-07-28) it is sent from inside the tool call ([`PeerAsker`]); a
//! timeout or a failure is not the human's refusal: where the session lists
//! `homelab_approve` the call is held for it instead, and where it does not
//! the refusal is final. The in-flight keep-alive (`keepalive::InFlight`)
//! pings the session while the call waits. On 2026-07-28 and later, which
//! have no server-to-client request, the call returns the form as an
//! `InputRequiredResult` ([`input_required`]) and the client retries it with
//! the answer ([`answer_of`]); nothing waits on the server.

use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use rmcp::RoleServer;
use rmcp::model::{
    ElicitRequest, ElicitRequestParams, ElicitResult, ElicitationAction, ElicitationSchema,
    InputRequest, InputRequests, InputRequiredResult, InputResponses,
};
use rmcp::service::Peer;

/// The form's one field.
pub const APPROVE_FIELD: &str = "approve";

/// What the human answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer {
    Approved,
    /// `accept` with `approve: false`.
    NotApproved,
    Declined,
    Cancelled,
    /// `accept` without content, or without a boolean `approve`.
    NoContent,
    /// No answer within the wait.
    Timeout,
    /// The request could not be sent or answered.
    Failed,
}

impl Answer {
    /// The answer as the audit row and `approval_declined` spell it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Answer::Approved => "approved",
            Answer::NotApproved => "not_approved",
            Answer::Declined => "declined",
            Answer::Cancelled => "cancelled",
            Answer::NoContent => "no_content",
            Answer::Timeout => "timeout",
            Answer::Failed => "failed",
        }
    }
}

/// The answer an elicitation result carries.
pub fn judge(action: ElicitationAction, content: Option<&serde_json::Value>) -> Answer {
    match action {
        ElicitationAction::Decline => Answer::Declined,
        ElicitationAction::Cancel => Answer::Cancelled,
        ElicitationAction::Accept => match content.and_then(|c| c.get(APPROVE_FIELD)) {
            Some(serde_json::Value::Bool(true)) => Answer::Approved,
            Some(serde_json::Value::Bool(false)) => Answer::NotApproved,
            _ => Answer::NoContent,
        },
        // An action this build does not know approves nothing.
        _ => Answer::Failed,
    }
}

/// Asks the human of one session.
pub trait Asker: Send + Sync {
    /// Ask about `summary`, waiting at most `wait`.
    fn ask<'a>(
        &'a self,
        summary: &'a str,
        wait: Duration,
    ) -> Pin<Box<dyn Future<Output = Answer> + Send + 'a>>;
}

/// The form: one required boolean.
fn schema() -> ElicitationSchema {
    ElicitationSchema::builder()
        .required_bool_with(APPROVE_FIELD, |b| {
            b.title("Approve this change")
                .description("Run the call described above")
        })
        .build_unchecked()
}

/// The key of the form in an `InputRequiredResult`'s `inputRequests`, and of
/// its answer in the retry's `inputResponses`.
pub const INPUT_KEY: &str = "approve";

/// The ask of a 2026-07-28 call that needs the human: the same form a
/// session is sent, returned in place of the call's result. `approval_id` is
/// the `requestState` the retry echoes (the id of the held call, see
/// [`super::pending`]).
pub fn input_required(summary: &str, approval_id: &str) -> InputRequiredResult {
    let form = ElicitRequest::new(ElicitRequestParams::FormElicitationParams {
        meta: None,
        message: summary.to_string(),
        requested_schema: schema(),
    });
    let mut requests = InputRequests::new();
    requests.insert(INPUT_KEY.to_string(), InputRequest::Elicitation(form));
    InputRequiredResult::new(Some(requests), Some(approval_id.to_string()))
}

/// The human's answer a retry carries: [`Answer::NoContent`] when the retry
/// has none for the form, or one that is not an elicitation result.
pub fn answer_of(responses: Option<&InputResponses>) -> Answer {
    let Some(raw) = responses.and_then(|r| r.get(INPUT_KEY)) else {
        return Answer::NoContent;
    };
    match serde_json::from_value::<ElicitResult>(raw.clone()) {
        Ok(r) => judge(r.action, r.content.as_ref()),
        Err(_) => Answer::NoContent,
    }
}

/// The session's peer, asked by `elicitation/create`.
pub struct PeerAsker(pub Peer<RoleServer>);

impl Asker for PeerAsker {
    fn ask<'a>(
        &'a self,
        summary: &'a str,
        wait: Duration,
    ) -> Pin<Box<dyn Future<Output = Answer> + Send + 'a>> {
        Box::pin(async move {
            let params = ElicitRequestParams::FormElicitationParams {
                meta: None,
                message: summary.to_string(),
                requested_schema: schema(),
            };
            match tokio::time::timeout(wait, self.0.create_elicitation(params)).await {
                Err(_) => Answer::Timeout,
                Ok(Err(e)) => {
                    tracing::warn!(error = %e, "approval elicitation failed");
                    Answer::Failed
                }
                Ok(Ok(r)) => judge(r.action, r.content.as_ref()),
            }
        })
    }
}

#[cfg(test)]
pub mod testing {
    use super::*;
    use std::sync::Mutex;

    /// An asker that answers from a script and records what it was asked.
    #[derive(Default)]
    pub struct FakeAsker {
        pub answers: Mutex<Vec<Answer>>,
        pub asked: Mutex<Vec<String>>,
    }

    impl FakeAsker {
        pub fn answering(answers: &[Answer]) -> Self {
            Self {
                answers: Mutex::new(answers.iter().rev().copied().collect()),
                asked: Mutex::default(),
            }
        }
    }

    impl Asker for FakeAsker {
        fn ask<'a>(
            &'a self,
            summary: &'a str,
            _wait: Duration,
        ) -> Pin<Box<dyn Future<Output = Answer> + Send + 'a>> {
            self.asked.lock().unwrap().push(summary.to_string());
            let a = self
                .answers
                .lock()
                .unwrap()
                .pop()
                .unwrap_or(Answer::Timeout);
            Box::pin(async move { a })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rmcp::model::{
        CallToolRequestParams, CallToolResult, ClientCapabilities, ClientConfig, ContentBlock,
        ElicitResult, ElicitationCapability, FormElicitationCapability, Implementation,
        ServerCapabilities, ServerConfig,
    };
    use rmcp::service::{RequestContext, RoleClient};
    use rmcp::{ClientHandler, ErrorData, ServerHandler, ServiceExt};
    use serde_json::json;

    #[test]
    fn only_accept_with_true_approves() {
        use ElicitationAction::*;
        assert_eq!(
            judge(Accept, Some(&json!({"approve": true}))),
            Answer::Approved
        );
        assert_eq!(
            judge(Accept, Some(&json!({"approve": false}))),
            Answer::NotApproved
        );
        assert_eq!(
            judge(Accept, Some(&json!({"approve": "true"}))),
            Answer::NoContent
        );
        assert_eq!(judge(Accept, Some(&json!({}))), Answer::NoContent);
        assert_eq!(judge(Accept, None), Answer::NoContent);
        assert_eq!(
            judge(Decline, Some(&json!({"approve": true}))),
            Answer::Declined
        );
        assert_eq!(
            judge(Cancel, Some(&json!({"approve": true}))),
            Answer::Cancelled
        );
    }

    /// A client answering every elicitation with one fixed result, and
    /// recording the form it was shown.
    #[derive(Clone)]
    struct ScriptedClient {
        result: Option<ElicitResult>,
        shown: std::sync::Arc<Mutex<Vec<(String, serde_json::Value)>>>,
    }
    use std::sync::Mutex;

    impl ClientHandler for ScriptedClient {
        fn get_info(&self) -> ClientConfig {
            let mut caps = ClientCapabilities::default();
            caps.elicitation =
                Some(ElicitationCapability::new().with_form(FormElicitationCapability::default()));
            ClientConfig::new(caps, Implementation::new("scripted", "1"))
        }

        async fn create_elicitation(
            &self,
            request: ElicitRequestParams,
            _context: RequestContext<RoleClient>,
        ) -> Result<ElicitResult, ErrorData> {
            if let ElicitRequestParams::FormElicitationParams {
                message,
                requested_schema,
                ..
            } = request
            {
                self.shown
                    .lock()
                    .unwrap()
                    .push((message, serde_json::to_value(requested_schema).unwrap()));
            }
            match &self.result {
                Some(r) => Ok(r.clone()),
                // Never answers: the server's wait runs out.
                None => std::future::pending().await,
            }
        }
    }

    /// A server whose one tool asks its caller through [`PeerAsker`].
    #[derive(Clone)]
    struct AskingServer;

    impl ServerHandler for AskingServer {
        fn get_info(&self) -> ServerConfig {
            ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
        }

        async fn call_tool(
            &self,
            _request: CallToolRequestParams,
            context: RequestContext<rmcp::RoleServer>,
        ) -> Result<rmcp::model::CallToolResponse, ErrorData> {
            let answer = PeerAsker(context.peer.clone())
                .ask("summary text", Duration::from_millis(500))
                .await;
            Ok(CallToolResult::success(vec![ContentBlock::text(answer.as_str())]).into())
        }
    }

    /// The real rmcp wire: the client sees the summary and a one-boolean
    /// form, and each kind of answer is judged.
    #[tokio::test]
    async fn the_peer_asker_against_an_rmcp_client() {
        let accept = |content: Option<serde_json::Value>| {
            Some({
                let r = ElicitResult::new(ElicitationAction::Accept);
                match content {
                    Some(c) => r.with_content(c),
                    None => r,
                }
            })
        };
        let bare = |action| Some(ElicitResult::new(action));
        for (result, expected) in [
            (accept(Some(json!({"approve": true}))), Answer::Approved),
            (accept(Some(json!({"approve": false}))), Answer::NotApproved),
            (accept(None), Answer::NoContent),
            (bare(ElicitationAction::Decline), Answer::Declined),
            (bare(ElicitationAction::Cancel), Answer::Cancelled),
            (None, Answer::Timeout),
        ] {
            let (server_io, client_io) = tokio::io::duplex(64 * 1024);
            let server = tokio::spawn(async move {
                let running = AskingServer.serve(server_io).await.expect("server");
                let _ = running.waiting().await;
            });
            let shown = std::sync::Arc::new(Mutex::new(Vec::new()));
            let client = ScriptedClient {
                result,
                shown: shown.clone(),
            }
            .serve(client_io)
            .await
            .expect("client");
            let out = client
                .call_tool(CallToolRequestParams::new("ask"))
                .await
                .expect("call");
            let text = out.content[0].as_text().expect("text").text.clone();
            assert_eq!(text, expected.as_str());
            let shown = shown.lock().unwrap().clone();
            assert_eq!(shown.len(), 1);
            assert_eq!(shown[0].0, "summary text");
            assert_eq!(shown[0].1["required"], json!(["approve"]));
            assert_eq!(shown[0].1["properties"]["approve"]["type"], "boolean");
            client.cancel().await.expect("cancel");
            server.abort();
        }
    }
}
