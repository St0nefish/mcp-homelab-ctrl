//! One log line per authenticated MCP HTTP response, written when the response
//! *ends*.
//!
//! `tool call completed` (in `main.rs`) is logged when a handler returns,
//! before rmcp has written the answer anywhere, so it cannot say whether the
//! client got it. When a client reports `transport dropped mid-call; response
//! for tool "x" was lost`, the question is what happened to that call's
//! response stream. [`trace`] answers it for every request on the MCP routes:
//!
//! - `complete`: the stream ran to its end, or reported that it had nothing more
//!   to send when hyper let go of it (an empty `202`, a single full frame). It does
//!   not prove a peer read the bytes;
//! - `peer_dropped`: the body was dropped before its end, which is what the
//!   server sees when whatever holds the other end of the connection (a reverse
//!   proxy, the devbox sidecar, the client) closes it;
//! - `error`: the body failed while being produced.
//!
//! Matched on `session` against the `tool call completed` line of the same
//! call, a `peer_dropped` that follows `completed` means the answer existed and
//! the connection was cut before or while it was sent; no `completed` at all
//! means the handler never returned.

use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Instant;

use axum::body::Body;
use axum::extract::Request;
use axum::middleware::Next;
use axum::response::Response;
use http_body::Frame;
use tracing::info;

use crate::session_gone::session_of;

/// How a response body ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// The body produced its last frame.
    Complete,
    /// The body was dropped before its last frame: the connection was closed
    /// under it.
    PeerDropped,
    /// Producing the body failed.
    Error,
}

impl Ending {
    fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::PeerDropped => "peer_dropped",
            Self::Error => "error",
        }
    }
}

/// A response body that reports how it ended, once.
pub struct Traced<B: http_body::Body> {
    inner: B,
    bytes: u64,
    done: Option<Box<dyn FnOnce(Ending, u64) + Send>>,
}

impl<B: http_body::Body> Traced<B> {
    /// `inner`, with `done` called exactly once: with the ending and the
    /// number of data bytes that passed.
    pub fn new(inner: B, done: impl FnOnce(Ending, u64) + Send + 'static) -> Self {
        Self {
            inner,
            bytes: 0,
            done: Some(Box::new(done)),
        }
    }

    fn finish(&mut self, ending: Ending) {
        if let Some(done) = self.done.take() {
            done(ending, self.bytes);
        }
    }
}

impl<B> http_body::Body for Traced<B>
where
    B: http_body::Body + Unpin,
{
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.inner).poll_frame(cx);
        match &polled {
            Poll::Ready(Some(Ok(frame))) => {
                if let Some(data) = frame.data_ref() {
                    this.bytes += bytes::Buf::remaining(data) as u64;
                }
            }
            Poll::Ready(Some(Err(_))) => this.finish(Ending::Error),
            Poll::Ready(None) => this.finish(Ending::Complete),
            Poll::Pending => {}
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
}

impl<B: http_body::Body> Drop for Traced<B> {
    fn drop(&mut self) {
        // hyper stops polling a body that reports its end (an empty `202`, a
        // single full frame) and drops it without a final `None`; that is a
        // body that was sent whole, not one that was cut.
        let ending = if self.inner.is_end_stream() {
            Ending::Complete
        } else {
            Ending::PeerDropped
        };
        self.finish(ending);
    }
}

/// Middleware: log how each response on the MCP routes ended.
pub async fn trace(req: Request, next: Next) -> Response {
    let started = Instant::now();
    let method = req.method().clone();
    let path = req.uri().path().to_owned();
    let request_session = session_of(req.headers());
    let response = next.run(req).await;
    // `initialize` names no session; its answer carries the new one.
    let session = request_session
        .or_else(|| session_of(response.headers()))
        .unwrap_or_else(|| "-".to_owned());
    let status = response.status().as_u16();
    let to_headers_ms = started.elapsed().as_millis() as u64;
    let (parts, body) = response.into_parts();
    let traced = Traced::new(body, move |ending, bytes| {
        info!(
            %method,
            path = %path,
            session = %session,
            status,
            to_headers_ms,
            elapsed_ms = started.elapsed().as_millis() as u64,
            bytes,
            ending = ending.as_str(),
            "mcp response ended"
        );
    });
    Response::from_parts(parts, Body::new(traced))
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use bytes::Bytes;
    use http_body_util::{BodyExt, Empty, Full};

    use super::*;

    type Seen = Arc<Mutex<Vec<(Ending, u64)>>>;

    fn recorder() -> (Seen, impl FnOnce(Ending, u64) + Send + 'static) {
        let seen: Seen = Arc::default();
        let sink = seen.clone();
        (seen, move |e, n| sink.lock().expect("lock").push((e, n)))
    }

    /// A body that yields the given chunks in order; an `Err` chunk fails it.
    struct Scripted(VecDeque<Result<&'static str, &'static str>>);

    impl http_body::Body for Scripted {
        type Data = Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
            Poll::Ready(self.0.pop_front().map(|c| {
                c.map(|s| Frame::data(Bytes::from_static(s.as_bytes())))
                    .map_err(std::io::Error::other)
            }))
        }
    }

    fn chunks(items: Vec<Result<&'static str, &'static str>>) -> Scripted {
        Scripted(items.into())
    }

    /// Read to the end: the ending is `Complete` with every byte counted.
    #[tokio::test]
    async fn a_body_read_to_its_end_is_complete() {
        let (seen, done) = recorder();
        let body = Traced::new(chunks(vec![Ok("ab"), Ok("cde")]), done);
        let collected = body.collect().await.expect("collect").to_bytes();
        assert_eq!(&collected[..], b"abcde");
        assert_eq!(*seen.lock().expect("lock"), vec![(Ending::Complete, 5)]);
    }

    /// Dropped part-way: the connection went away under the stream.
    #[tokio::test]
    async fn a_body_dropped_before_its_end_is_peer_dropped() {
        let (seen, done) = recorder();
        let mut body = Traced::new(chunks(vec![Ok("ab"), Ok("cde")]), done);
        let first = body.frame().await.expect("a frame").expect("ok");
        assert_eq!(first.into_data().expect("data"), Bytes::from_static(b"ab"));
        drop(body);
        assert_eq!(*seen.lock().expect("lock"), vec![(Ending::PeerDropped, 2)]);
    }

    /// A failing body is an error, and is reported once, not again on drop.
    #[tokio::test]
    async fn a_failing_body_is_an_error_and_is_reported_once() {
        let (seen, done) = recorder();
        let mut body = Traced::new(chunks(vec![Ok("ab"), Err("reset")]), done);
        body.frame().await.expect("a frame").expect("ok");
        assert!(body.frame().await.expect("a frame").is_err());
        drop(body);
        assert_eq!(*seen.lock().expect("lock"), vec![(Ending::Error, 2)]);
    }

    /// A body that reports its own end is complete even when dropped without a final
    /// `None`, which is how hyper sends an empty `202` or a single full frame.
    #[tokio::test]
    async fn a_body_that_was_sent_whole_is_complete_without_a_final_poll() {
        let (seen, done) = recorder();
        drop(Traced::new(Empty::<Bytes>::new(), done));
        assert_eq!(*seen.lock().expect("lock"), vec![(Ending::Complete, 0)]);

        let (seen, done) = recorder();
        let mut body = Traced::new(Full::new(Bytes::from_static(b"abc")), done);
        body.frame().await.expect("a frame").expect("ok");
        drop(body);
        assert_eq!(*seen.lock().expect("lock"), vec![(Ending::Complete, 3)]);
    }

    /// Dropped without ever being polled (a response nobody started to send).
    #[tokio::test]
    async fn an_unread_body_is_peer_dropped_with_no_bytes() {
        let (seen, done) = recorder();
        drop(Traced::new(chunks(vec![Ok("ab")]), done));
        assert_eq!(*seen.lock().expect("lock"), vec![(Ending::PeerDropped, 0)]);
    }
}
