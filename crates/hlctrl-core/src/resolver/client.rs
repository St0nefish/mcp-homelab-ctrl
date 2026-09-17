//! Dials the operator's `secrets-agent` daemon over the forwarded unix
//! socket and fetches exactly one value.
//!
//! See `docs/file-management-design.md` §6.1: the socket dialed here is the
//! MCP-host end of an `ssh -N -R` tunnel the operator's own machine opens
//! into their local `secrets-agentd`; nothing here knows or cares that the
//! socket is forwarded rather than local.

use std::path::Path;
use std::time::Duration;

use tokio::net::UnixStream;

use super::proto::{self, AgentError, ClientRequest, DaemonReply};
use super::{Attribute, OpRef, SecretValue};
use crate::error::{HlError, Result};

/// Fetch one field (or, with `?attribute=otp`, one live TOTP code) through
/// the resolver socket at `socket`.
///
/// `timeout` bounds the whole round trip — connect, send, and the daemon's
/// reply — and is deliberately generous: an uncached fetch blocks on the
/// operator approving a 1Password prompt. A caller that gets
/// [`HlError::ResolverTimeout`] should treat it exactly like an unapproved
/// prompt, not a transient network blip.
///
/// The returned [`SecretValue`] is never logged, and no error path here
/// includes the plaintext — the daemon's own error variants never carry one
/// either (see [`proto::AgentError`]).
pub async fn fetch(socket: &Path, op_ref: &OpRef, timeout: Duration) -> Result<SecretValue> {
    match tokio::time::timeout(timeout, fetch_inner(socket, op_ref)).await {
        Ok(result) => result,
        Err(_) => Err(HlError::ResolverTimeout {
            message: format!(
                "resolver did not reply within {:.1}s (the operator may not have approved \
                 the 1Password prompt in time)",
                timeout.as_secs_f64()
            ),
        }),
    }
}

async fn fetch_inner(socket: &Path, op_ref: &OpRef) -> Result<SecretValue> {
    let mut stream =
        UnixStream::connect(socket)
            .await
            .map_err(|e| HlError::ResolverUnreachable {
                message: format!(
                    "failed to connect to resolver socket {}: {e}",
                    socket.display()
                ),
            })?;

    // secrets-agent's `ClientRequest::Get` field is a plain string carrying
    // whatever comes after `<item>/` in the op:// reference; the OTP
    // attribute rides along as a `?attribute=otp` suffix on that same string
    // (the documented `op read` syntax for "current code, not stored seed").
    // See `OpRef`/`Attribute` doc comments.
    let field = match op_ref.attribute {
        Some(Attribute::Otp) => format!("{}?attribute=otp", op_ref.field),
        None => op_ref.field.clone(),
    };
    let request = ClientRequest::Get {
        vault: op_ref.vault.clone(),
        item: op_ref.item.clone(),
        field,
    };

    proto::write_frame(&mut stream, &request)
        .await
        .map_err(|e| HlError::ResolverUnreachable {
            message: format!("failed to send request to resolver: {e}"),
        })?;

    let reply: DaemonReply = proto::read_frame(&mut stream)
        .await
        .map_err(|e| HlError::ResolverUnreachable {
            message: format!("failed to read resolver reply: {e}"),
        })?
        .ok_or_else(|| HlError::ResolverUnreachable {
            message: "resolver closed the connection without replying".to_string(),
        })?;

    match reply {
        DaemonReply::Value(value) => Ok(SecretValue::new(value)),
        DaemonReply::Error(err) => Err(classify_agent_error(err)),
        other => Err(HlError::ResolverUnreachable {
            message: format!("unexpected resolver reply: {other:?}"),
        }),
    }
}

/// Classify the daemon's own [`AgentError`] into the `hlctrl` error taxonomy.
///
/// The daemon has no dedicated "denied" wire variant: an allowlist refusal
/// from the helper is flattened into
/// `AgentError::BackendError("not allowed")` or
/// `AgentError::BackendError("helper rejected the request path")` (see the
/// doc comment on [`proto::AgentError`]). Those two exact messages are the
/// only ones mapped to [`HlError::ResolverDenied`]; every other `AgentError`
/// becomes [`HlError::ResolverUnreachable`] with the daemon's own message
/// preserved verbatim. None of these variants carry the secret value itself.
fn classify_agent_error(err: AgentError) -> HlError {
    let is_denial = matches!(
        &err,
        AgentError::BackendError(msg)
            if msg == "not allowed" || msg == "helper rejected the request path"
    );
    if is_denial {
        return HlError::ResolverDenied {
            message: err.to_string(),
        };
    }
    HlError::ResolverUnreachable {
        message: err.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    async fn serve_one<F>(listener: UnixListener, respond: F)
    where
        F: FnOnce(ClientRequest) -> DaemonReply + Send + 'static,
    {
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let req: ClientRequest = proto::read_frame(&mut stream)
                .await
                .expect("read request")
                .expect("some request");
            let reply = respond(req);
            proto::write_frame(&mut stream, &reply)
                .await
                .expect("write reply");
        });
    }

    fn some_op_ref() -> OpRef {
        OpRef::parse("op://vault/n8n/api_key").expect("valid ref")
    }

    #[tokio::test]
    async fn fetch_returns_value_on_success() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind");

        serve_one(listener, |_req| {
            DaemonReply::Value("the-secret".to_string())
        })
        .await;

        let value = fetch(&sock_path, &some_op_ref(), Duration::from_secs(5))
            .await
            .expect("fetch should succeed");
        assert_eq!(value.expose(), "the-secret");
    }

    #[tokio::test]
    async fn fetch_maps_not_allowed_to_resolver_denied() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind");

        serve_one(listener, |_req| {
            DaemonReply::Error(AgentError::BackendError("not allowed".to_string()))
        })
        .await;

        let err = fetch(&sock_path, &some_op_ref(), Duration::from_secs(5))
            .await
            .expect_err("fetch should be denied");
        assert!(
            matches!(err, HlError::ResolverDenied { .. }),
            "got: {err:?}"
        );
    }

    #[tokio::test]
    async fn fetch_maps_other_agent_error_to_resolver_unreachable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind");

        serve_one(listener, |_req| {
            DaemonReply::Error(AgentError::HelperUnavailable("socket gone".to_string()))
        })
        .await;

        let err = fetch(&sock_path, &some_op_ref(), Duration::from_secs(5))
            .await
            .expect_err("fetch should fail");
        match err {
            HlError::ResolverUnreachable { message } => {
                assert!(message.contains("socket gone"), "got: {message}");
            }
            other => panic!("expected ResolverUnreachable, got: {other:?}"),
        }
    }

    #[tokio::test]
    async fn fetch_maps_missing_socket_to_resolver_unreachable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("does-not-exist.sock");

        let err = fetch(&sock_path, &some_op_ref(), Duration::from_secs(5))
            .await
            .expect_err("fetch should fail");
        assert!(
            matches!(err, HlError::ResolverUnreachable { .. }),
            "got: {err:?}"
        );
    }

    #[tokio::test]
    async fn fetch_sends_otp_attribute_suffix() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock_path = dir.path().join("agent.sock");
        let listener = UnixListener::bind(&sock_path).expect("bind");

        serve_one(listener, |req| {
            let ClientRequest::Get { field, .. } = req else {
                panic!("expected Get");
            };
            assert_eq!(field, "otp?attribute=otp");
            DaemonReply::Value("123456".to_string())
        })
        .await;

        let op_ref = OpRef::parse("op://vault/n8n/otp?attribute=otp").expect("valid ref");
        let value = fetch(&sock_path, &op_ref, Duration::from_secs(5))
            .await
            .expect("fetch should succeed");
        assert_eq!(value.expose(), "123456");
    }
}
