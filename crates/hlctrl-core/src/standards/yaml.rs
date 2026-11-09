//! A raw compose file as a tree of nodes, each with the line it starts on,
//! so a finding can name and quote the line it is about.
//!
//! Built from `saphyr-parser` events (the span-reporting parser this crate
//! already uses for redaction). Only the start line of a node is used, which
//! the parser reports exactly; the text a finding quotes is that whole source
//! line, so no span end is ever trusted.
//!
//! An alias (`*name`) is resolved to a copy of the node its anchor (`&name`)
//! is on, lines included, and a merge key (`<<: *a`, `<<: [*a, *b]`) adds
//! the merged mappings' entries to a lookup ([`Node::entry`]) after the
//! mapping's own, as YAML merges them: a fact that comes through an anchor
//! is placed, and its comment read, where the anchor's node is written.

use saphyr_parser::{Event, Parser};

/// One node of a raw YAML document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Node {
    Scalar {
        value: String,
        line: usize,
    },
    Map {
        entries: Vec<Entry>,
        line: usize,
    },
    Seq {
        items: Vec<Node>,
        line: usize,
    },
    /// `*name` whose anchor is not defined before it: not resolved.
    Alias {
        line: usize,
    },
}

/// One mapping entry: its key (a scalar key's text; a complex key is
/// skipped), the line the key is on, and the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub key: String,
    pub line: usize,
    pub value: Node,
}

impl Node {
    /// The line the node starts on (1-based).
    pub fn line(&self) -> usize {
        match self {
            Node::Scalar { line, .. }
            | Node::Map { line, .. }
            | Node::Seq { line, .. }
            | Node::Alias { line } => *line,
        }
    }

    /// The value of `key`, when this is a mapping that has it.
    pub fn get(&self, key: &str) -> Option<&Node> {
        self.entry(key).map(|e| &e.value)
    }

    /// The entry of `key`, when this is a mapping that has it: its own,
    /// else one a merge key (`<<`) brings in, the first merged mapping first.
    pub fn entry(&self, key: &str) -> Option<&Entry> {
        let Node::Map { entries, .. } = self else {
            return None;
        };
        if let Some(e) = entries.iter().find(|e| e.key == key && e.key != MERGE_KEY) {
            return Some(e);
        }
        let merged = entries.iter().find(|e| e.key == MERGE_KEY)?;
        match &merged.value {
            m @ Node::Map { .. } => m.entry(key),
            Node::Seq { items, .. } => items.iter().find_map(|m| m.entry(key)),
            _ => None,
        }
    }

    /// The entries, when this is a mapping.
    pub fn entries(&self) -> &[Entry] {
        match self {
            Node::Map { entries, .. } => entries,
            _ => &[],
        }
    }

    /// The items, when this is a sequence.
    pub fn items(&self) -> &[Node] {
        match self {
            Node::Seq { items, .. } => items,
            _ => &[],
        }
    }

    /// The text, when this is a scalar.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Node::Scalar { value, .. } => Some(value),
            _ => None,
        }
    }
}

/// The YAML merge key.
pub const MERGE_KEY: &str = "<<";

/// The nodes anchors were set on, by the parser's anchor id.
type Anchors = std::collections::HashMap<usize, Node>;

/// `text` parsed: its first document's root, or `None` for an empty
/// document or one the parser refuses (the render already decided the file
/// is valid; a raw file that cannot be placed only loses its line numbers).
pub fn parse(text: &str) -> Option<Node> {
    // The first error ends the stream: the parser may keep answering errors.
    let mut events = Parser::new_from_str(text).map_while(Result::ok);
    loop {
        match events.next()? {
            (Event::DocumentStart(_), _) => break,
            (Event::StreamEnd, _) => return None,
            _ => {}
        }
    }
    let (first, span) = events.next()?;
    node(first, span.start.line(), &mut events, &mut Anchors::new())
}

fn node<'a>(
    ev: Event<'a>,
    line: usize,
    events: &mut impl Iterator<Item = (Event<'a>, saphyr_parser::Span)>,
    anchors: &mut Anchors,
) -> Option<Node> {
    let (n, anchor) = match ev {
        Event::Scalar(v, _, anchor, _) => (
            Node::Scalar {
                value: v.into_owned(),
                line,
            },
            anchor,
        ),
        Event::Alias(id) => {
            return Some(anchors.get(&id).cloned().unwrap_or(Node::Alias { line }));
        }
        Event::SequenceStart(anchor, _) => {
            let mut items = Vec::new();
            loop {
                let (ev, span) = events.next()?;
                if matches!(ev, Event::SequenceEnd) {
                    break;
                }
                items.push(node(ev, span.start.line(), events, anchors)?);
            }
            (Node::Seq { items, line }, anchor)
        }
        Event::MappingStart(anchor, _) => {
            let mut entries = Vec::new();
            loop {
                let (ev, span) = events.next()?;
                if matches!(ev, Event::MappingEnd) {
                    break;
                }
                let key_line = span.start.line();
                let key = node(ev, key_line, events, anchors)?;
                let (ev, span) = events.next()?;
                let value = node(ev, span.start.line(), events, anchors)?;
                if let Node::Scalar { value: key, .. } = key {
                    entries.push(Entry {
                        key,
                        line: key_line,
                        value,
                    });
                }
            }
            (Node::Map { entries, line }, anchor)
        }
        _ => return None,
    };
    if anchor != 0 {
        anchors.insert(anchor, n.clone());
    }
    Some(n)
}

/// Line `line` (1-based) of `text`, without its line ending
/// ([`crate::line`] semantics: `str::lines`).
pub fn source_line(text: &str, line: usize) -> Option<&str> {
    line.checked_sub(1).and_then(|i| text.lines().nth(i))
}

/// Whether line `line` of `text` carries a comment: a `#` after the value
/// on the line itself (outside quotes), or a comment-only line directly
/// above it.
pub fn has_comment(text: &str, line: usize) -> bool {
    let own = source_line(text, line).is_some_and(|l| trailing_comment(l).is_some());
    let above =
        line > 1 && source_line(text, line - 1).is_some_and(|l| l.trim_start().starts_with('#'));
    own || above
}

/// The start of a YAML comment on `l` (a `#` at the line start or after
/// whitespace, outside quotes).
fn trailing_comment(l: &str) -> Option<usize> {
    let mut quote: Option<char> = None;
    let mut prev_space = true;
    for (i, c) in l.char_indices() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == '\'' || c == '"' => quote = Some(c),
            None if c == '#' && prev_space => return Some(i),
            None => {}
        }
        prev_space = c == ' ' || c == '\t';
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nodes_carry_their_lines() {
        let text =
            "services:\n  web:\n    image: nginx\n    networks:\n      - net-a\n      - net-b\n";
        let root = parse(text).unwrap();
        let web = root.get("services").unwrap().get("web").unwrap();
        assert_eq!(root.entry("services").unwrap().line, 1);
        assert_eq!(root.get("services").unwrap().entry("web").unwrap().line, 2);
        assert_eq!(web.get("image").unwrap().line(), 3);
        assert_eq!(web.get("image").unwrap().as_str(), Some("nginx"));
        let nets = web.get("networks").unwrap().items();
        assert_eq!(nets[1].line(), 6);
        assert_eq!(nets[1].as_str(), Some("net-b"));
    }

    #[test]
    fn flow_collections_and_aliases_parse() {
        let text = "x-a: &a {k: v}\nservices: {web: {cap_drop: [ALL]}, b: *a}\n";
        let root = parse(text).unwrap();
        let s = root.get("services").unwrap();
        assert_eq!(
            s.get("web").unwrap().get("cap_drop").unwrap().items()[0].as_str(),
            Some("ALL")
        );
        // The alias is the anchored node, with the anchor's line.
        assert_eq!(s.get("b").unwrap().get("k").unwrap().as_str(), Some("v"));
        assert_eq!(s.get("b").unwrap().line(), 1);
        assert_eq!(parse(""), None);
        assert_eq!(parse("a: [1, 2\n"), None);
    }

    /// A merge key brings the anchored mapping's entries in, after the
    /// mapping's own, each with the line it is written on.
    #[test]
    fn merge_keys_bring_in_the_anchored_entries() {
        let text = "x-base: &base\n  cap_add:\n    - NET_ADMIN # vpn\n  read_only: true\nx-more: &more\n  user: \"1000\"\nservices:\n  web:\n    <<: [*base, *more]\n    read_only: false\n";
        let root = parse(text).unwrap();
        let web = root.get("services").unwrap().get("web").unwrap();
        let cap = &web.get("cap_add").unwrap().items()[0];
        assert_eq!((cap.as_str(), cap.line()), (Some("NET_ADMIN"), 3));
        assert!(has_comment(text, cap.line()));
        assert_eq!(web.get("read_only").unwrap().as_str(), Some("false"));
        assert_eq!(web.entry("user").unwrap().line, 6);
        let single = parse("x: &x {a: 1}\ny:\n  <<: *x\n").unwrap();
        assert_eq!(
            single.get("y").unwrap().get("a").unwrap().as_str(),
            Some("1")
        );
    }

    #[test]
    fn a_comment_is_on_the_line_or_directly_above() {
        let text = "a:\n  subnet: 10.0.0.0/24 # vpn routing\n  # policy routing\n  b: 1\n  c: \"x # y\"\n  d: x#y\n";
        assert!(has_comment(text, 2));
        assert!(has_comment(text, 4));
        assert!(!has_comment(text, 5));
        assert!(!has_comment(text, 6));
        assert_eq!(
            source_line(text, 2),
            Some("  subnet: 10.0.0.0/24 # vpn routing")
        );
        assert_eq!(source_line(text, 0), None);
    }
}
