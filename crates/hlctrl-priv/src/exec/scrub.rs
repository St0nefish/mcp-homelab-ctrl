//! Streaming scrub of known secret values out of a child's output
//! (`docker.exec`, §10.5).
//!
//! A [`SecretSet`] holds the literal values the helper knows are secret for
//! the container being run in; a [`Scrubber`] (one per output stream) replaces
//! every occurrence in the bytes passing through with [`REDACTION_TOKEN`].
//! Matching is on bytes, before any decoding, and holds back only a trailing
//! run that is a proper prefix of some value, so a value split across two pipe
//! reads is still caught and unrelated output is not delayed.
//!
//! This is a literal match. A value the command transforms before printing
//! (base64, hex, reversed, one character at a time) is not recognized; the
//! scrub narrows what a careless `env` or `cat` returns, it does not make
//! exec safe against a caller that is trying to exfiltrate.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

/// What replaces a scrubbed value. The same text as the controller's
/// `hlctrl_core::files::redact::REDACTION_TOKEN`.
pub const REDACTION_TOKEN: &str = "<redacted>";

/// The shortest value that is scrubbed. A shorter one (`1`, `true`, `root`)
/// would shred ordinary output without protecting anything.
pub const SCRUB_MIN_LEN: usize = 6;

/// The values to scrub, longest first, and how many were replaced so far
/// across every [`Scrubber`] made from it.
#[derive(Debug)]
pub struct SecretSet {
    values: Vec<Vec<u8>>,
    /// Which bytes some value starts with: a position holding any other byte
    /// is output, and costs no comparison.
    first: [bool; 256],
    redactions: AtomicU32,
}

impl SecretSet {
    /// A set of `values`: those shorter than [`SCRUB_MIN_LEN`] are dropped,
    /// duplicates merged.
    pub fn new<I, V>(values: I) -> Arc<Self>
    where
        I: IntoIterator<Item = V>,
        V: AsRef<[u8]>,
    {
        let mut values: Vec<Vec<u8>> = values
            .into_iter()
            .map(|v| v.as_ref().to_vec())
            .filter(|v| v.len() >= SCRUB_MIN_LEN)
            .collect();
        values.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
        values.dedup();
        let mut first = [false; 256];
        for v in &values {
            first[usize::from(v[0])] = true;
        }
        Arc::new(Self {
            values,
            first,
            redactions: AtomicU32::new(0),
        })
    }

    /// Whether there is nothing to scrub.
    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// How many occurrences were replaced so far.
    pub fn redactions(&self) -> u32 {
        self.redactions.load(Ordering::Relaxed)
    }

    /// The longest value in `data` starting at `data[0]`, if any.
    fn matching(&self, data: &[u8]) -> Option<usize> {
        if !self.first[usize::from(*data.first()?)] {
            return None;
        }
        self.values
            .iter()
            .find(|v| data.starts_with(v))
            .map(Vec::len)
    }

    /// Whether `data` (shorter than the value it would need) could still grow
    /// into a value.
    fn is_partial(&self, data: &[u8]) -> bool {
        if !data.first().is_some_and(|&b| self.first[usize::from(b)]) {
            return false;
        }
        self.values
            .iter()
            .any(|v| v.len() > data.len() && v.starts_with(data))
    }
}

/// One output stream's scrub state: the run of bytes held back because they
/// might be the start of a value.
#[derive(Debug)]
pub struct Scrubber {
    set: Arc<SecretSet>,
    held: Vec<u8>,
}

impl Scrubber {
    pub fn new(set: Arc<SecretSet>) -> Self {
        Self {
            set,
            held: Vec::new(),
        }
    }

    /// The scrubbed form of `chunk`, less any trailing bytes held back.
    pub fn push(&mut self, chunk: &[u8]) -> Vec<u8> {
        if self.set.is_empty() {
            return chunk.to_vec();
        }
        let mut data = std::mem::take(&mut self.held);
        data.extend_from_slice(chunk);
        self.scan(&data, false)
    }

    /// Scrub `data`; unless `at_end`, hold back a trailing run that could
    /// still grow into a (longer) value, even when it already equals a
    /// shorter one.
    fn scan(&mut self, data: &[u8], at_end: bool) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        let mut i = 0;
        while i < data.len() {
            let rest = &data[i..];
            if !at_end && self.set.is_partial(rest) {
                self.held = rest.to_vec();
                return out;
            }
            if let Some(len) = self.set.matching(rest) {
                out.extend_from_slice(REDACTION_TOKEN.as_bytes());
                self.set.redactions.fetch_add(1, Ordering::Relaxed);
                i += len;
            } else {
                out.push(data[i]);
                i += 1;
            }
        }
        out
    }

    /// What is still held when the stream ends: no value can grow any more,
    /// so it is scrubbed as a whole and the rest is ordinary output.
    pub fn finish(&mut self) -> Vec<u8> {
        let held = std::mem::take(&mut self.held);
        self.scan(&held, true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scrub_chunks(values: &[&str], chunks: &[&str]) -> (String, u32) {
        let set = SecretSet::new(values);
        let mut s = Scrubber::new(set.clone());
        let mut out = Vec::new();
        for c in chunks {
            out.extend(s.push(c.as_bytes()));
        }
        out.extend(s.finish());
        (String::from_utf8(out).unwrap(), set.redactions())
    }

    #[test]
    fn a_value_in_one_chunk_is_replaced() {
        let (out, n) = scrub_chunks(&["hunter22"], &["pw=hunter22\n"]);
        assert_eq!(out, "pw=<redacted>\n");
        assert_eq!(n, 1);
    }

    #[test]
    fn a_value_split_across_chunks_is_replaced() {
        let (out, n) = scrub_chunks(&["hunter22"], &["pw=hun", "ter", "22 done"]);
        assert_eq!(out, "pw=<redacted> done");
        assert_eq!(n, 1);
    }

    #[test]
    fn a_held_prefix_that_never_completes_is_released() {
        let (out, n) = scrub_chunks(&["hunter22"], &["pw=hunt", "ing"]);
        assert_eq!(out, "pw=hunting");
        assert_eq!(n, 0);
        let (out, _) = scrub_chunks(&["hunter22"], &["ends with hunter"]);
        assert_eq!(out, "ends with hunter");
    }

    #[test]
    fn the_longest_overlapping_value_wins() {
        let (out, n) = scrub_chunks(&["secret", "secret-token"], &["x secret-token y"]);
        assert_eq!(out, "x <redacted> y");
        assert_eq!(n, 1);
    }

    #[test]
    fn a_shorter_value_ending_a_chunk_does_not_leak_the_longer_one() {
        let (out, n) = scrub_chunks(&["secret", "secret-token"], &["x secret", "-token y"]);
        assert_eq!(out, "x <redacted> y");
        assert_eq!(n, 1);
        let (out, n) = scrub_chunks(&["secret", "secret-token"], &["ends secret"]);
        assert_eq!(out, "ends <redacted>");
        assert_eq!(n, 1);
    }

    #[test]
    fn adjacent_and_repeated_values_are_all_replaced() {
        let (out, n) = scrub_chunks(&["aaaaaa", "bbbbbb"], &["aaaaaabbbbbb aaaaaa"]);
        assert_eq!(out, "<redacted><redacted> <redacted>");
        assert_eq!(n, 3);
    }

    #[test]
    fn short_values_are_not_scrubbed() {
        let (out, n) = scrub_chunks(&["root", "12345"], &["root 12345"]);
        assert_eq!(out, "root 12345");
        assert_eq!(n, 0);
    }

    #[test]
    fn bytes_around_a_match_need_not_be_utf8() {
        let set = SecretSet::new(["hunter22"]);
        let mut s = Scrubber::new(set);
        let mut out = s.push(b"\xff\xfehunter22\xc3");
        out.extend(s.finish());
        assert_eq!(out, b"\xff\xfe<redacted>\xc3");
    }

    #[test]
    fn an_empty_set_passes_everything_through() {
        let (out, n) = scrub_chunks(&[], &["anything ", "at all"]);
        assert_eq!(out, "anything at all");
        assert_eq!(n, 0);
    }
}
