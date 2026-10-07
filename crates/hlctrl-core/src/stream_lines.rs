//! Lines from a node helper's output streams (§4.3 of
//! `docs/decisions/node-privileged-helper.md`).
//!
//! The helper forwards a child's stdout (stream 1) and stderr (stream 2) as
//! raw chunks: a chunk boundary can fall anywhere, including inside a line,
//! and chunks of the two streams interleave. [`LineSink`] keeps one partial
//! line per stream and emits a line only when it is complete, so a line of
//! one stream is never spliced with bytes of the other.
//!
//! A line ending is removed by [`crate::line::strip_line_ending_bytes`], the
//! one definition of what a line ending is: exactly one `\n`, optionally
//! preceded by one `\r`. Nothing else is trimmed; a line's own trailing
//! whitespace is data.

use tokio::sync::mpsc::UnboundedSender;

use crate::line::strip_line_ending_bytes;
use crate::priv_client::StreamSink;
use hlctrl_priv::proto::stream::STREAM_ERR;

/// One complete line from a helper output stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamLine {
    /// The line, without its line ending. Bytes that are not UTF-8 are
    /// replaced (`U+FFFD`); output lines are shown, never parsed as names.
    pub line: String,
    /// `true` for stream 2 (stderr).
    pub is_stderr: bool,
}

/// Splits stream 1 and stream 2 into lines, each on its own, and hands every
/// complete line to `out` in the order it completed.
///
/// Call [`finish`](Self::finish) after the call returns: a final line without
/// a line ending is still a line.
pub struct LineSink {
    out: UnboundedSender<StreamLine>,
    partial_out: Vec<u8>,
    partial_err: Vec<u8>,
}

impl LineSink {
    pub fn new(out: UnboundedSender<StreamLine>) -> Self {
        Self {
            out,
            partial_out: Vec::new(),
            partial_err: Vec::new(),
        }
    }

    /// Emit what remains of each stream as a final line.
    pub fn finish(&mut self) {
        for is_stderr in [false, true] {
            let rest = std::mem::take(self.partial(is_stderr));
            if !rest.is_empty() {
                self.emit(&rest, is_stderr);
            }
        }
    }

    fn partial(&mut self, is_stderr: bool) -> &mut Vec<u8> {
        if is_stderr {
            &mut self.partial_err
        } else {
            &mut self.partial_out
        }
    }

    fn emit(&self, bytes: &[u8], is_stderr: bool) {
        // A closed receiver means nobody reads the lines any more; the call
        // itself still runs to its end.
        let _ = self.out.send(StreamLine {
            line: String::from_utf8_lossy(bytes).into_owned(),
            is_stderr,
        });
    }
}

impl StreamSink for LineSink {
    fn on_data(&mut self, stream: u8, bytes: &[u8]) {
        let is_stderr = stream == STREAM_ERR;
        let mut buf = std::mem::take(self.partial(is_stderr));
        buf.extend_from_slice(bytes);
        let mut start = 0;
        while let Some(pos) = buf[start..].iter().position(|&b| b == b'\n') {
            let end = start + pos + 1;
            self.emit(strip_line_ending_bytes(&buf[start..end]), is_stderr);
            start = end;
        }
        buf.drain(..start);
        *self.partial(is_stderr) = buf;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hlctrl_priv::proto::stream::STREAM_OUT;

    fn collect(chunks: &[(u8, &[u8])]) -> Vec<StreamLine> {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let mut sink = LineSink::new(tx);
        for (s, b) in chunks {
            sink.on_data(*s, b);
        }
        sink.finish();
        drop(sink);
        let mut v = Vec::new();
        while let Ok(l) = rx.try_recv() {
            v.push(l);
        }
        v
    }

    fn out(s: &str) -> StreamLine {
        StreamLine {
            line: s.into(),
            is_stderr: false,
        }
    }

    fn err(s: &str) -> StreamLine {
        StreamLine {
            line: s.into(),
            is_stderr: true,
        }
    }

    #[test]
    fn lines_split_across_chunks_and_streams_stay_whole() {
        let got = collect(&[
            (STREAM_OUT, b"he"),
            (STREAM_ERR, b"warn"),
            (STREAM_OUT, b"llo\nwor"),
            (STREAM_ERR, b"ing\r\n"),
            (STREAM_OUT, b"ld"),
        ]);
        assert_eq!(got, vec![out("hello"), err("warning"), out("world")]);
    }

    #[test]
    fn only_one_line_ending_is_removed() {
        let got = collect(&[(STREAM_OUT, b"a \r\r\n\nb\t\n")]);
        assert_eq!(got, vec![out("a \r"), out(""), out("b\t")]);
    }
}
