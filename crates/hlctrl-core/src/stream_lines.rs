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
//!
//! The sink is bounded. Each byte is examined once, a line is held up to
//! [`MAX_LINE_BYTES`] (a longer one is emitted cut, marked
//! [`StreamLine::truncated`]), and an optional total budget caps what a
//! caller that collects the lines will hold.

use tokio::sync::mpsc::UnboundedSender;

use crate::line::strip_line_ending_bytes;
use crate::priv_client::StreamSink;
use hlctrl_priv::proto::stream::STREAM_ERR;

/// The longest line [`LineSink`] holds, in bytes, its line ending included.
///
/// A line longer than this is emitted cut at this length with
/// [`StreamLine::truncated`] set, and the rest of it up to its line ending is
/// discarded. The cut line is not trimmed or stripped: its text is a byte
/// prefix of the line.
pub const MAX_LINE_BYTES: usize = 1024 * 1024;

/// One line from a helper output stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamLine {
    /// The line, without its line ending. Bytes that are not UTF-8 are
    /// replaced (`U+FFFD`); output lines are shown, never parsed as names.
    pub line: String,
    /// `true` for stream 2 (stderr).
    pub is_stderr: bool,
    /// `true` when the line was longer than the sink's line cap and `line`
    /// is only its first bytes.
    pub truncated: bool,
}

/// What one stream has buffered.
#[derive(Default)]
struct Pending {
    /// The start of the line being read; never holds a `\n`.
    partial: Vec<u8>,
    /// The line being read was over the cap and has been emitted; its
    /// remaining bytes are dropped up to the next `\n`.
    skipping: bool,
}

/// Splits stream 1 and stream 2 into lines, each on its own, and hands every
/// complete line to `out` in the order it completed.
///
/// [`truncated`](Self::truncated) reports whether the line cap or the total
/// budget cut anything.
///
/// Call [`finish`](Self::finish) after the call returns: a final line without
/// a line ending is still a line.
pub struct LineSink {
    out: UnboundedSender<StreamLine>,
    pending_out: Pending,
    pending_err: Pending,
    max_line: usize,
    /// Bytes of line text still deliverable; `None` is unbounded.
    budget: Option<usize>,
    truncated: bool,
}

impl LineSink {
    pub fn new(out: UnboundedSender<StreamLine>) -> Self {
        Self {
            out,
            pending_out: Pending::default(),
            pending_err: Pending::default(),
            max_line: MAX_LINE_BYTES,
            budget: None,
            truncated: false,
        }
    }

    /// A sink that delivers at most `max_total` bytes of line text, counting
    /// both streams; a line that does not fit is dropped, as is every later
    /// one, and [`truncated`](Self::truncated) is set.
    #[must_use]
    pub fn with_total_budget(mut self, max_total: usize) -> Self {
        self.budget = Some(max_total);
        self
    }

    /// Override the per-line cap (tests).
    #[cfg(test)]
    fn with_max_line(mut self, max_line: usize) -> Self {
        self.max_line = max_line;
        self
    }

    /// `true` when a line was cut at the line cap or dropped for the total
    /// budget.
    pub fn truncated(&self) -> bool {
        self.truncated
    }

    /// Emit what remains of each stream as a final line.
    pub fn finish(&mut self) {
        for is_stderr in [false, true] {
            let rest = std::mem::take(&mut self.pending(is_stderr).partial);
            if !rest.is_empty() {
                self.emit(&rest, is_stderr, false);
            }
        }
    }

    fn pending(&mut self, is_stderr: bool) -> &mut Pending {
        if is_stderr {
            &mut self.pending_err
        } else {
            &mut self.pending_out
        }
    }

    fn emit(&mut self, bytes: &[u8], is_stderr: bool, cut: bool) {
        if cut {
            self.truncated = true;
        }
        if let Some(left) = self.budget.as_mut() {
            if bytes.len() > *left {
                self.truncated = true;
                *left = 0;
                return;
            }
            *left -= bytes.len();
        }
        // A closed receiver means nobody reads the lines any more; the call
        // itself still runs to its end.
        let _ = self.out.send(StreamLine {
            line: String::from_utf8_lossy(bytes).into_owned(),
            is_stderr,
            truncated: cut,
        });
    }
}

impl StreamSink for LineSink {
    fn on_data(&mut self, stream: u8, mut bytes: &[u8]) {
        let is_stderr = stream == STREAM_ERR;
        while !bytes.is_empty() {
            // Only the new bytes are scanned: the held partial never holds a
            // line ending.
            let nl = bytes.iter().position(|&b| b == b'\n');
            if self.pending(is_stderr).skipping {
                // The rest of an over-long line, already emitted cut.
                match nl {
                    Some(p) => {
                        self.pending(is_stderr).skipping = false;
                        bytes = &bytes[p + 1..];
                        continue;
                    }
                    None => return,
                }
            }
            let upto = nl.map_or(bytes.len(), |p| p + 1);
            let max_line = self.max_line;
            let held = self.pending(is_stderr).partial.len();
            let room = max_line - held;
            if upto > room {
                // This line passes the cap: emit its first `max_line` bytes
                // as they are and drop the rest up to its line ending.
                let p = self.pending(is_stderr);
                p.partial.extend_from_slice(&bytes[..room]);
                p.skipping = true;
                let cut = std::mem::take(&mut p.partial);
                self.emit(&cut, is_stderr, true);
                bytes = &bytes[room..];
                continue;
            }
            self.pending(is_stderr)
                .partial
                .extend_from_slice(&bytes[..upto]);
            if nl.is_some() {
                let line = std::mem::take(&mut self.pending(is_stderr).partial);
                self.emit(strip_line_ending_bytes(&line), is_stderr, false);
            }
            bytes = &bytes[upto..];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hlctrl_priv::proto::stream::STREAM_OUT;

    fn drain(
        sink: LineSink,
        mut rx: tokio::sync::mpsc::UnboundedReceiver<StreamLine>,
    ) -> Vec<StreamLine> {
        drop(sink);
        let mut v = Vec::new();
        while let Ok(l) = rx.try_recv() {
            v.push(l);
        }
        v
    }

    fn collect(chunks: &[(u8, &[u8])]) -> Vec<StreamLine> {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let mut sink = LineSink::new(tx);
        for (s, b) in chunks {
            sink.on_data(*s, b);
        }
        sink.finish();
        drain(sink, rx)
    }

    fn out(s: &str) -> StreamLine {
        StreamLine {
            line: s.into(),
            is_stderr: false,
            truncated: false,
        }
    }

    fn err(s: &str) -> StreamLine {
        StreamLine {
            line: s.into(),
            is_stderr: true,
            truncated: false,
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

    #[test]
    fn newline_free_run_is_cut_at_the_cap_and_the_next_line_is_intact() {
        // 8 MiB with no line ending, in 64 KiB chunks, then a normal line.
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let mut sink = LineSink::new(tx);
        let chunk = vec![b'x'; 64 * 1024];
        for _ in 0..128 {
            sink.on_data(STREAM_OUT, &chunk);
        }
        sink.on_data(STREAM_OUT, b"tail\nnext\n");
        sink.finish();
        assert!(sink.truncated());
        let got = drain(sink, rx);
        assert_eq!(got.len(), 2, "one cut line and the line after it");
        assert!(got[0].truncated);
        assert_eq!(got[0].line.len(), MAX_LINE_BYTES);
        assert_eq!(got[1], out("next"));
    }

    #[test]
    fn cut_line_keeps_a_byte_prefix_untrimmed() {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let mut sink = LineSink::new(tx).with_max_line(8);
        sink.on_data(STREAM_OUT, b"ab \t \r\r\r\r\r\nz\n");
        sink.finish();
        let got = drain(sink, rx);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].line, "ab \t \r\r\r");
        assert!(got[0].truncated);
        assert_eq!(got[1], out("z"));
    }

    #[test]
    fn a_line_of_exactly_the_cap_is_not_truncated() {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let mut sink = LineSink::new(tx).with_max_line(4);
        sink.on_data(STREAM_OUT, b"abc\n");
        sink.finish();
        assert!(!sink.truncated());
        assert_eq!(drain(sink, rx), vec![out("abc")]);
    }

    #[test]
    fn total_budget_drops_later_lines_and_flags_truncation() {
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        let mut sink = LineSink::new(tx).with_total_budget(7);
        sink.on_data(STREAM_OUT, b"abcd\nefgh\nij\n");
        sink.finish();
        assert!(sink.truncated());
        assert_eq!(drain(sink, rx), vec![out("abcd")]);
    }
}
