//! NDJSON framing (§4.1) and the line limits of §4.4.
//!
//! A message is one line, split by the [`crate::line`] rule: the line ending
//! is exactly one `\n`, optionally preceded by one `\r`, and nothing else is
//! removed. [`LineBuffer`] is sans-I/O so the helper (blocking `std::io`) and
//! the client (tokio) share one implementation of the split and the limits;
//! [`FrameReader`] drives it over a blocking reader.

use std::io::Read;

use crate::line::strip_line_ending_bytes;

/// Size limits from §4.4.
pub mod limits {
    /// The request line (the request object). Large enough for a
    /// `lock.session` of `lock::MAX_KEYS` keys with 255-byte names.
    pub const REQUEST_LINE: usize = 2 * 1024 * 1024;
    /// A client line after the request (`stream.data` / `stream.end`).
    pub const CLIENT_LINE: usize = 96 * 1024;
    /// A decoded `stream.data` chunk, either direction.
    pub const STREAM_CHUNK: usize = 64 * 1024;
    /// A line from the helper: the final response, or a notification. The
    /// client enforces the same limit.
    pub const RESPONSE_LINE: usize = 16 * 1024 * 1024;
    /// Stream-in total for file and secret content and compose candidates.
    pub const STREAM_IN_CONTENT: u64 = 1024 * 1024;
    /// Stream-in total for a `secret.env_set` value.
    pub const STREAM_IN_ENV_VALUE: u64 = 64 * 1024;
    /// Stream-in total for `docker.exec` stdin.
    pub const STREAM_IN_EXEC: u64 = 16 * 1024 * 1024;
    /// Stream-in total for `docker.copy_in`'s file content.
    pub const STREAM_IN_COPY: u64 = 16 * 1024 * 1024;
    /// `docker.exec` run time when the request names none.
    pub const EXEC_TIMEOUT_DEFAULT_SECS: u32 = 60;
    /// The longest `docker.exec` `timeout_secs` a request may ask for.
    pub const EXEC_TIMEOUT_MAX_SECS: u32 = 3600;
    /// `docker.exec` output (streams 1 and 2 together) when the request
    /// names no `max_output_bytes`.
    pub const EXEC_OUTPUT_DEFAULT: u32 = 1024 * 1024;
    /// The largest `docker.exec` `max_output_bytes` a request may ask for.
    pub const EXEC_OUTPUT_MAX: u32 = 16 * 1024 * 1024;
    /// How long a `docker.logs` child may run (a `--follow` one included).
    pub const LOGS_TIMEOUT_SECS: u64 = 120;
    /// The most bytes (streams 1 and 2 together) a `docker.logs` child may
    /// write before it is killed.
    pub const LOGS_OUTPUT_MAX: usize = 16 * 1024 * 1024;
    /// A session closes after this long with no request (§4.2).
    pub const SESSION_IDLE: std::time::Duration = std::time::Duration::from_secs(600);
    /// Once a request line has started, it must be complete within this
    /// long; an input stream must reach `stream.end` within this long of the
    /// handler starting to read it. Otherwise the helper closes the
    /// connection (§4.4).
    pub const REQUEST_DEADLINE: std::time::Duration = std::time::Duration::from_secs(60);
    /// A single write to the client may block this long before the helper
    /// treats the peer as gone (§4.4).
    pub const WRITE_STALL: std::time::Duration = std::time::Duration::from_secs(60);
}

/// Why a frame could not be produced.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    /// A line's content (its line ending excluded) is longer than the limit,
    /// or the unterminated tail already is.
    #[error("line exceeds the limit of {limit} bytes")]
    TooLong { limit: usize },
    /// The stream ended in the middle of a line.
    #[error("stream ended inside a line ({len} bytes without a line ending)")]
    Truncated { len: usize },
}

/// Accumulates bytes and yields complete lines, each with exactly one line
/// ending removed.
#[derive(Debug, Default)]
pub struct LineBuffer {
    buf: Vec<u8>,
    /// How far `buf` has been searched for `\n` without finding one, so a
    /// long line arriving in many small reads is scanned once, not
    /// quadratically.
    scanned: usize,
}

impl LineBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Append bytes read from the transport.
    pub fn extend(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Whether any bytes are buffered.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// The next complete line, if one is buffered.
    ///
    /// `limit` bounds the line's content. An unterminated tail that already
    /// exceeds it fails at once, so a peer cannot make the reader buffer an
    /// unbounded line. (`limit + 1` bytes are tolerated unterminated: the last
    /// may be the `\r` of a `\r\n` ending.)
    ///
    /// # Errors
    ///
    /// [`FrameError::TooLong`].
    pub fn next_line(&mut self, limit: usize) -> Result<Option<Vec<u8>>, FrameError> {
        match self.buf[self.scanned..].iter().position(|&b| b == b'\n') {
            Some(i) => {
                let end = self.scanned + i + 1;
                let content_len = strip_line_ending_bytes(&self.buf[..end]).len();
                if content_len > limit {
                    return Err(FrameError::TooLong { limit });
                }
                let mut line: Vec<u8> = self.buf.drain(..end).collect();
                line.truncate(content_len);
                self.scanned = 0;
                Ok(Some(line))
            }
            None => {
                self.scanned = self.buf.len();
                if self.buf.len() > limit.saturating_add(1) {
                    return Err(FrameError::TooLong { limit });
                }
                Ok(None)
            }
        }
    }

    /// Called at end of stream: buffered bytes are a truncated line.
    ///
    /// # Errors
    ///
    /// [`FrameError::Truncated`] when bytes remain.
    pub fn finish(&self) -> Result<(), FrameError> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(FrameError::Truncated {
                len: self.buf.len(),
            })
        }
    }
}

/// A frame read failure: the framing was broken, or the transport failed.
#[derive(Debug, thiserror::Error)]
pub enum FrameReadError {
    #[error(transparent)]
    Frame(#[from] FrameError),
    #[error("read failed: {0}")]
    Io(#[from] std::io::Error),
}

/// Reads lines from a blocking reader through a [`LineBuffer`].
#[derive(Debug)]
pub struct FrameReader<R> {
    inner: R,
    buf: LineBuffer,
}

impl<R: Read> FrameReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            buf: LineBuffer::new(),
        }
    }

    pub fn get_ref(&self) -> &R {
        &self.inner
    }

    /// Whether bytes past the last returned line are already buffered.
    pub fn has_buffered(&self) -> bool {
        !self.buf.is_empty()
    }

    /// The next line, or `None` on a clean end of stream (between lines).
    ///
    /// # Errors
    ///
    /// [`FrameReadError::Frame`] for a line over `limit` or a stream that
    /// ends inside a line; [`FrameReadError::Io`] for a transport failure
    /// (including a read timeout).
    pub fn read_line(&mut self, limit: usize) -> Result<Option<Vec<u8>>, FrameReadError> {
        loop {
            if let Some(line) = self.poll_line(limit)? {
                return Ok(Some(line));
            }
            if self.fill()? == 0 {
                self.buf.finish()?;
                return Ok(None);
            }
        }
    }

    /// The next line if one is already buffered; never reads.
    ///
    /// # Errors
    ///
    /// [`FrameError::TooLong`].
    pub fn poll_line(&mut self, limit: usize) -> Result<Option<Vec<u8>>, FrameError> {
        self.buf.next_line(limit)
    }

    /// One read from the transport into the buffer; `Ok(0)` is end of
    /// stream; call [`Self::finish`] then.
    ///
    /// # Errors
    ///
    /// The transport's error (`Interrupted` is retried).
    pub fn fill(&mut self) -> std::io::Result<usize> {
        let mut chunk = [0u8; 8192];
        loop {
            match self.inner.read(&mut chunk) {
                Ok(n) => {
                    self.buf.extend(&chunk[..n]);
                    return Ok(n);
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// At end of stream: buffered bytes are a truncated line.
    ///
    /// # Errors
    ///
    /// [`FrameError::Truncated`].
    pub fn finish(&self) -> Result<(), FrameError> {
        self.buf.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(input: &[u8], limit: usize) -> Result<Vec<Vec<u8>>, FrameReadError> {
        let mut r = FrameReader::new(input);
        let mut out = Vec::new();
        while let Some(l) = r.read_line(limit)? {
            out.push(l);
        }
        Ok(out)
    }

    #[test]
    fn splits_by_the_line_rule() {
        let got = lines(b"a\nb \r\nc\r\r\n\n", 100).unwrap();
        assert_eq!(
            got,
            vec![b"a".to_vec(), b"b ".to_vec(), b"c\r".to_vec(), vec![]]
        );
    }

    #[test]
    fn truncated_tail_is_an_error() {
        let err = lines(b"a\nbc", 100).unwrap_err();
        assert!(matches!(
            err,
            FrameReadError::Frame(FrameError::Truncated { len: 2 })
        ));
    }

    #[test]
    fn limit_counts_content_not_the_ending() {
        assert_eq!(lines(b"abcd\r\n", 4).unwrap(), vec![b"abcd".to_vec()]);
        assert!(matches!(
            lines(b"abcde\n", 4).unwrap_err(),
            FrameReadError::Frame(FrameError::TooLong { limit: 4 })
        ));
    }

    #[test]
    fn unterminated_oversize_fails_without_waiting_for_a_newline() {
        let mut b = LineBuffer::new();
        b.extend(&[b'x'; 6]);
        assert_eq!(b.next_line(4), Err(FrameError::TooLong { limit: 4 }));
    }

    #[test]
    fn incremental_feed_matches_one_shot() {
        let input = b"first line\nsecond\r\nthird\n";
        let mut b = LineBuffer::new();
        let mut out = Vec::new();
        for byte in input {
            b.extend(&[*byte]);
            while let Some(l) = b.next_line(64).unwrap() {
                out.push(l);
            }
        }
        assert_eq!(out, lines(input, 64).unwrap());
        b.finish().unwrap();
    }
}
