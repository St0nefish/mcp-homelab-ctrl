//! Scrub of known secret values out of every op's output (§8.2): a child's
//! streams, and whole texts (reports, errors, file content).
//!
//! A [`SecretSet`] holds the literal values the helper knows are secret for
//! the op (built by `ops::scrub::Secrets`); a [`Scrubber`] (one per output stream) replaces
//! every occurrence in the bytes passing through with [`REDACTION_TOKEN`].
//! Matching is on bytes, before any decoding, and holds back only a trailing
//! run that is a proper prefix of some value, so a value split across two pipe
//! reads is still caught and unrelated output is not delayed.
//!
//! This is a literal match. A value the command transforms before printing
//! (base64, hex, reversed, one character at a time) is not recognized; the
//! scrub narrows what a careless `env`, `cat` or log line returns, it does
//! not make an op safe against a caller that is trying to exfiltrate.

use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::proto::error::HelperError;

/// What replaces a scrubbed value. The same text as the controller's
/// `hlctrl_core::files::redact::REDACTION_TOKEN`.
pub const REDACTION_TOKEN: &str = "<redacted>";

/// The shortest value that is scrubbed. A shorter one (`1`, `true`, `root`)
/// would shred ordinary output without protecting anything.
pub const SCRUB_MIN_LEN: usize = 6;

/// The most bytes of candidate values one [`SecretSet`] takes (values shorter
/// than [`SCRUB_MIN_LEN`] do not count). A set past it is refused rather than
/// scrubbed partly: an exec whose secrets cannot all be matched does not run.
pub const SCRUB_VALUES_MAX: usize = 16 * 1024 * 1024;

/// The forms `value` takes once a store or a report re-encodes it, beside
/// the value itself: its JSON string escape (`"` as `\"`, `\` as `\\`, a
/// control character as `\n` or `\u00XX`), once and twice, as
/// `crate::proto::digest::canonical_json` stores a value inside an item and
/// a JSON text holding that item escapes it again. Only the forms that differ
/// from the value are returned; a value that is not UTF-8 has none.
pub fn encoded_variants(value: &[u8]) -> Vec<Vec<u8>> {
    let Ok(text) = std::str::from_utf8(value) else {
        return Vec::new();
    };
    let escape = |s: &str| {
        let quoted = serde_json::Value::String(s.to_string()).to_string();
        quoted[1..quoted.len() - 1].to_string()
    };
    let mut out = Vec::new();
    let once = escape(text);
    if once != text {
        let twice = escape(&once);
        out.push(once.into_bytes());
        out.push(twice.into_bytes());
    }
    out
}

/// `file.read`'s view of a set (F14): a value shorter than this is kept only
/// when it looks random ([`crate::secret_shape::value_looks_random`]). A
/// short, plain value (`postgres`) would otherwise scrub every mention of it
/// in a compose file and leave the file unwritable through the file tools.
/// Logs, exec and compose output scrub the whole set.
pub const FILE_READ_MIN_LEN: usize = 16;

/// Whether `value` stays in `file.read`'s view ([`FILE_READ_MIN_LEN`]).
pub fn kept_for_file_read(value: &[u8]) -> bool {
    value.len() >= FILE_READ_MIN_LEN
        || std::str::from_utf8(value).is_ok_and(crate::secret_shape::value_looks_random)
}

/// A node of the value trie. Index 0 of the arena is the "none" link.
#[derive(Debug, Clone, Copy)]
struct Node {
    byte: u8,
    /// Some value ends here.
    terminal: bool,
    /// First child, 0 for none.
    child: u32,
    /// Next node with the same parent, 0 for none.
    sibling: u32,
}

/// The values to scrub, as a byte trie (so a match costs the length of the
/// longest value it can reach, however many values there are), and how many
/// were replaced so far across every [`Scrubber`] made from it.
#[derive(Debug)]
pub struct SecretSet {
    nodes: Vec<Node>,
    /// The node of each possible first byte, 0 for none: a position holding
    /// any other byte is output, and costs no comparison.
    top: [u32; 256],
    redactions: AtomicU32,
}

impl SecretSet {
    /// A set of `values`: those shorter than [`SCRUB_MIN_LEN`] are dropped,
    /// duplicates merged.
    ///
    /// # Errors
    ///
    /// `limit_exceeded` when the values that count together hold more than
    /// [`SCRUB_VALUES_MAX`] bytes.
    pub fn new<I, V>(values: I) -> Result<Arc<Self>, HelperError>
    where
        I: IntoIterator<Item = V>,
        V: AsRef<[u8]>,
    {
        let mut set = Self {
            nodes: vec![Node {
                byte: 0,
                terminal: false,
                child: 0,
                sibling: 0,
            }],
            top: [0; 256],
            redactions: AtomicU32::new(0),
        };
        let mut total = 0usize;
        for value in values {
            let value = value.as_ref();
            if value.len() < SCRUB_MIN_LEN {
                continue;
            }
            total = total.saturating_add(value.len());
            if total > SCRUB_VALUES_MAX {
                return Err(HelperError::limit_exceeded(
                    "secret scrub value bytes",
                    SCRUB_VALUES_MAX as u64,
                    total as u64,
                ));
            }
            set.insert(value);
        }
        Ok(Arc::new(set))
    }

    fn insert(&mut self, value: &[u8]) {
        let mut at = self.top[usize::from(value[0])];
        if at == 0 {
            at = self.push(value[0]);
            self.top[usize::from(value[0])] = at;
        }
        for &b in &value[1..] {
            let mut next = self.nodes[at as usize].child;
            while next != 0 && self.nodes[next as usize].byte != b {
                next = self.nodes[next as usize].sibling;
            }
            if next == 0 {
                next = self.push(b);
                self.nodes[next as usize].sibling = self.nodes[at as usize].child;
                self.nodes[at as usize].child = next;
            }
            at = next;
        }
        self.nodes[at as usize].terminal = true;
    }

    fn push(&mut self, byte: u8) -> u32 {
        // At most SCRUB_VALUES_MAX + 1 nodes: far below u32::MAX.
        let index = u32::try_from(self.nodes.len()).unwrap_or(u32::MAX);
        self.nodes.push(Node {
            byte,
            terminal: false,
            child: 0,
            sibling: 0,
        });
        index
    }

    /// The child of `at` holding `byte`, 0 for none.
    fn step(&self, at: u32, byte: u8) -> u32 {
        let mut next = self.nodes[at as usize].child;
        while next != 0 && self.nodes[next as usize].byte != byte {
            next = self.nodes[next as usize].sibling;
        }
        next
    }

    /// Whether there is nothing to scrub.
    pub fn is_empty(&self) -> bool {
        self.nodes.len() == 1
    }

    /// How many occurrences were replaced so far.
    pub fn redactions(&self) -> u32 {
        self.redactions.load(Ordering::Relaxed)
    }

    /// `data` scrubbed whole: a value at its very end is replaced too.
    pub fn scrub_bytes(self: &Arc<Self>, data: &[u8]) -> Vec<u8> {
        if self.is_empty() {
            return data.to_vec();
        }
        let mut s = Scrubber::new(self.clone());
        let mut out = s.push(data);
        out.extend(s.finish());
        out
    }

    /// `text` scrubbed whole. A replacement keeps valid UTF-8 valid unless a
    /// value is not itself UTF-8 and matched inside a character; such bytes
    /// are then shown as U+FFFD.
    pub fn scrub_str(self: &Arc<Self>, text: &str) -> String {
        if self.is_empty() {
            return text.to_string();
        }
        let out = self.scrub_bytes(text.as_bytes());
        String::from_utf8(out)
            .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
    }

    /// Scrub `text` in place.
    pub fn scrub_in_place(self: &Arc<Self>, text: &mut String) {
        if !self.is_empty() {
            *text = self.scrub_str(text);
        }
    }

    /// The longest value in `data` starting at `data[0]`, if any.
    fn matching(&self, data: &[u8]) -> Option<usize> {
        let mut at = self.top[usize::from(*data.first()?)];
        let mut best = None;
        let mut depth = 1;
        while at != 0 {
            if self.nodes[at as usize].terminal {
                best = Some(depth);
            }
            let Some(&b) = data.get(depth) else { break };
            at = self.step(at, b);
            depth += 1;
        }
        best
    }

    /// Whether `data` (shorter than the value it would need) could still grow
    /// into a value.
    fn is_partial(&self, data: &[u8]) -> bool {
        let Some(&first) = data.first() else {
            return false;
        };
        let mut at = self.top[usize::from(first)];
        for &b in &data[1..] {
            if at == 0 {
                return false;
            }
            at = self.step(at, b);
        }
        // Every leaf is a value's end, so a node with a child is a proper
        // prefix of a longer value.
        at != 0 && self.nodes[at as usize].child != 0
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
        let set = SecretSet::new(values).unwrap();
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
        let set = SecretSet::new(["hunter22"]).unwrap();
        let mut s = Scrubber::new(set);
        let mut out = s.push(b"\xff\xfehunter22\xc3");
        out.extend(s.finish());
        assert_eq!(out, b"\xff\xfe<redacted>\xc3");
    }

    /// Thousands of values sharing a long prefix: each is found, each near
    /// miss is not, and the work does not grow with the number of values.
    #[test]
    fn a_large_set_matches_exactly_and_quickly() {
        let values: Vec<String> = (0..20_000)
            .map(|i| format!("-----shared-prefix-{i:08}-tail"))
            .collect();
        let set = SecretSet::new(&values).unwrap();
        let mut s = Scrubber::new(set.clone());
        let mut input = Vec::new();
        for v in values.iter().step_by(1000) {
            input.extend_from_slice(v.as_bytes());
            input.push(b' ');
        }
        input
            .extend_from_slice(b"-----shared-prefix-99999999-tail -----shared-prefix-00000001-tai");
        let started = std::time::Instant::now();
        let mut out = s.push(&input);
        out.extend(s.finish());
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        let out = String::from_utf8(out).unwrap();
        assert_eq!(set.redactions(), 20);
        assert!(out.ends_with("-----shared-prefix-99999999-tail -----shared-prefix-00000001-tai"));
        assert_eq!(out.matches(REDACTION_TOKEN).count(), 20);
    }

    /// A set whose values hold more than the cap is refused, not truncated.
    #[test]
    fn a_set_past_the_byte_cap_is_refused() {
        let big = vec![b'x'; SCRUB_VALUES_MAX / 2 + 1];
        let e = SecretSet::new([big.as_slice(), big.as_slice()]).unwrap_err();
        assert_eq!(e.kind, crate::proto::error::ErrorKind::LimitExceeded);
        // Values too short to count do not count towards it.
        let ok = SecretSet::new(std::iter::repeat_n(b"short".as_slice(), 10_000_000)).unwrap();
        assert!(ok.is_empty());
        // At the cap exactly is fine.
        let half = vec![b'y'; SCRUB_VALUES_MAX / 2];
        assert!(SecretSet::new([half.as_slice(), half.as_slice()]).is_ok());
    }

    /// A value with a quote, a backslash or a control character is also
    /// matched in its JSON-escaped forms; a plain one has none.
    #[test]
    fn a_value_is_matched_in_its_json_escaped_forms() {
        assert!(encoded_variants(b"plain-value").is_empty());
        assert!(encoded_variants(b"\xff\xfe-not-utf8").is_empty());
        let value = "pa\"ss\\wd\n1";
        let mut values = vec![value.as_bytes().to_vec()];
        values.extend(encoded_variants(value.as_bytes()));
        let set = SecretSet::new(&values).unwrap();
        let stored = crate::proto::digest::canonical_json(&serde_json::json!({"k": value}));
        assert_eq!(set.scrub_str(&stored), r#"{"k":"<redacted>"}"#);
        let twice = serde_json::Value::String(stored).to_string();
        assert_eq!(set.scrub_str(&twice), r#""{\"k\":\"<redacted>\"}""#);
        assert_eq!(set.scrub_str(value), "<redacted>");
    }

    #[test]
    fn an_empty_set_passes_everything_through() {
        let (out, n) = scrub_chunks(&[], &["anything ", "at all"]);
        assert_eq!(out, "anything at all");
        assert_eq!(n, 0);
    }

    /// F14: `file.read`'s view keeps a value of 16 bytes or more, and a
    /// shorter one only when it looks random.
    #[test]
    fn the_file_read_view_drops_short_plain_values() {
        assert!(!kept_for_file_read(b"postgres"));
        assert!(!kept_for_file_read(b"fifteen-bytes-x"));
        assert!(kept_for_file_read(b"sixteen-bytes-xx"));
        assert!(!kept_for_file_read(b"\xff\xfe\xfd\xfc\xfb\xfa"));
    }

    #[test]
    fn scrubbing_a_whole_text_catches_a_value_at_its_end() {
        let set = SecretSet::new(["hunter22"]).unwrap();
        assert_eq!(set.scrub_str("pw hunter22"), "pw <redacted>");
        assert_eq!(set.redactions(), 1);
        let mut s = String::from("no match");
        set.scrub_in_place(&mut s);
        assert_eq!(s, "no match");
    }
}
