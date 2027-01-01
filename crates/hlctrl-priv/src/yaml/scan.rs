//! The pre-pass: one walk over the parser's events, before the text is
//! deserialized, for what the deserializer does not report itself.
//!
//! It finds whether the document has any content (so an empty one can be
//! told from `null`), and, as [`Rules`] ask, refuses a tag outside an allowed
//! set, a plain integer with a leading zero, a plain integer past the 64-bit
//! range, or a merge key whose value is null. The events come from the same
//! parser the deserializer uses (`serde_saphyr::granit_parser`), so both read
//! the same nodes.
//!
//! A syntax error ends the walk without an error of its own: the parse that
//! always follows the pre-pass reports it, with its position (a text with a
//! syntax error is never an empty document). What the walk found before the
//! error still counts.

use serde_saphyr::granit_parser::{Event, Options, Parser, ScalarStyle, Span, Tag};

use super::Error;
use crate::yaml_guard::AnchorAt;

/// The options of every walk in this module: the parser's defaults, with
/// comment emission off.
///
/// No walk reads a comment, and a parser that emits them buffers a run of
/// them while it looks ahead (before a block value, say) and refuses the file
/// past a fixed count (`too many buffered comments`). A comment is still
/// scanned and checked as syntax; it is just not captured, so how many a file
/// holds cannot decide whether it is valid.
pub(super) fn parser_options() -> Options {
    let mut options = Options::default();
    options.emit_comments = false;
    options
}

/// What the pre-pass refuses, beyond reading the document's shape.
#[derive(Clone, Copy, Debug, Default)]
pub struct Rules<'a> {
    /// When set, refuse every explicit tag except the YAML core-schema tags
    /// (`!!str`, `!!int`, `!!float`, `!!bool`, `!!null`, `!!map`, `!!seq`)
    /// and the local tags named here, without their `!` (`&["override",
    /// "reset"]` accepts `!override` and `!reset`). On any node: a value, a
    /// key, a collection, or the document root. `None` accepts every tag
    /// (and the deserializer then ignores it).
    pub tags: Option<&'a [&'a str]>,
    /// Refuse a plain, untagged scalar spelled as a decimal integer with a
    /// leading zero (`0644`, `-007`, `+00`), which YAML 1.1 reads as octal
    /// and YAML 1.2 as decimal.
    pub leading_zero_ints: bool,
    /// Refuse a plain, untagged integer (decimal, `0x`, `0o` or `0b`) outside
    /// the `i64`/`u64` range, which the deserializer would otherwise read as
    /// a wider integer, a float or a string.
    pub int_range: bool,
    /// Refuse a merge key `<<` (plain, untagged) whose value is a scalar
    /// (`<<: 5`, `<<: ~`, `<<:`) or an alias of one, or a list holding a
    /// scalar (`<<: [~]`, `<<: [1]`) or a list (`<<: [[*a]]`): the
    /// deserializer would read a null as merging nothing and flatten a
    /// nested list, and its own refusal of the rest is worded apart. All are
    /// [`Error::BadMerge`].
    pub strict_merge: bool,
    /// Refuse a raw NEL (U+0085), LINE SEPARATOR (U+2028) or PARAGRAPH
    /// SEPARATOR (U+2029) anywhere in the text, a comment included
    /// ([`Error::LineSeparator`]). This reader keeps them as characters
    /// (YAML 1.2); a YAML 1.1 reader such as compose's breaks a line at
    /// them, so the two would read different keys from one text. An escape
    /// in a double-quoted scalar (`"\u2028"`) is not raw and passes.
    pub line_separators: bool,
    /// Refuse a `!!timestamp` scalar ([`Error::Tag`]). The deserializer
    /// refuses one in an untyped value but reads its text into a string
    /// field; every read refuses it.
    pub timestamps: bool,
}

impl<'a> Rules<'a> {
    /// Both rule sets at once: a rule is on when either has it on; tags are
    /// restricted when either restricts them (to the allowed set of the one
    /// that does; when both do, `self`'s).
    pub(crate) fn union(self, other: Rules<'a>) -> Rules<'a> {
        Rules {
            tags: self.tags.or(other.tags),
            leading_zero_ints: self.leading_zero_ints || other.leading_zero_ints,
            int_range: self.int_range || other.int_range,
            strict_merge: self.strict_merge || other.strict_merge,
            line_separators: self.line_separators || other.line_separators,
            timestamps: self.timestamps || other.timestamps,
        }
    }
}

/// The first raw NEL, U+2028 or U+2029 in `text`, as a refusal naming its
/// code point and 1-indexed line and column (in characters). Lines are
/// counted at `\n`, as the parser counts them.
fn check_line_separators(text: &str) -> Result<(), Error> {
    if !text.contains(['\u{85}', '\u{2028}', '\u{2029}']) {
        return Ok(());
    }
    let (mut line, mut column) = (1u64, 1u64);
    for c in text.chars() {
        match c {
            '\u{85}' | '\u{2028}' | '\u{2029}' => {
                return Err(Error::LineSeparator {
                    code_point: c as u32,
                    line,
                    column,
                });
            }
            '\n' => {
                line += 1;
                column = 1;
            }
            _ => column += 1,
        }
    }
    Ok(())
}

/// Where the walk is: inside a mapping (and whether the next node is a key,
/// and whether the key just read was `<<`) or a sequence.
enum Frame {
    Mapping {
        at_key: bool,
        after_merge_key: bool,
    },
    /// `merge_list`: the sequence is the value of a merge key, so each item
    /// is merged.
    Sequence {
        merge_list: bool,
    },
}

/// An empty node: the parser stands in a zero-width plain `~` for it.
fn is_empty_node(value: &str, style: ScalarStyle, span: &Span) -> bool {
    matches!(style, ScalarStyle::Plain { .. })
        && value == "~"
        && span.start.index() == span.end.index()
}

/// What the pre-pass found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Summary {
    /// The document has a node: anything but an empty, whitespace or
    /// comment-only text or a bare `---`. `~` and `null` are content, and
    /// so is a syntax error.
    pub has_content: bool,
    /// A mapping key carries a tag that is not a core-schema one. The
    /// deserializer takes such a key and its untagged twin for two keys, so
    /// a read checks the text with [`repeated_key`].
    pub tagged_key: bool,
    /// A null carries a tag the reader ignores (`!reset null`). The
    /// deserializer takes one for a value where an `Option` is read, so a
    /// typed read respells it first.
    pub tagged_null: bool,
    /// A plain integer is past the 64-bit range. The deserializer hands one
    /// over as a 128-bit integer, which few targets take.
    pub wide_int: bool,
}

/// Walk `text` once and apply `rules`.
pub fn check(text: &str, rules: &Rules<'_>) -> Result<Summary, Error> {
    if rules.line_separators {
        check_line_separators(text)?;
    }
    let mut summary = Summary {
        has_content: false,
        tagged_key: false,
        tagged_null: false,
        wide_int: false,
    };
    let mut stack: Vec<Frame> = Vec::new();
    // The anchors defined on scalars, for a merge of an alias.
    let mut scalar_anchors = std::collections::HashSet::new();
    for item in Parser::new_from_str_with_options(text, parser_options()) {
        // A syntax error is the deserializer's to report: it counts as
        // content, so that the parse runs (`[` is not an empty document).
        let Ok((event, span)) = item else {
            summary.has_content = true;
            break;
        };
        // A node event: the position it fills in its parent decides what
        // the merge rule makes of it. `merged`: the node is merged into a
        // mapping (a merge key's value, or an item of a merge list).
        let is_node = matches!(
            event,
            Event::Scalar { .. }
                | Event::SequenceStart { .. }
                | Event::MappingStart { .. }
                | Event::Alias { .. }
        );
        let (merged, key) = match stack.last_mut() {
            Some(Frame::Mapping {
                at_key,
                after_merge_key,
            }) if is_node => {
                let was_key = *at_key;
                let merged = !was_key && *after_merge_key;
                *at_key = !was_key;
                *after_merge_key = false;
                (merged, was_key)
            }
            Some(Frame::Sequence { merge_list }) if is_node => (*merge_list, false),
            _ => (false, false),
        };
        match event {
            Event::Scalar {
                value,
                style,
                anchor_id: anchor,
                tag,
                ..
            } => {
                // An empty node as the whole document is no content.
                let empty_root = stack.is_empty()
                    && anchor == 0
                    && tag.is_none()
                    && is_empty_node(&value, style, &span);
                if !empty_root {
                    summary.has_content = true;
                }
                if anchor != 0 {
                    scalar_anchors.insert(anchor);
                }
                summary.wide_int |=
                    matches!(style, ScalarStyle::Plain { .. }) && is_int_out_of_range(&value);
                // A scalar is never a mapping: merging one is refused.
                if merged && rules.strict_merge {
                    let (line, column) = position(&span, false);
                    return Err(Error::BadMerge { line, column });
                }
                if let Some(tag) = &tag {
                    check_tag(tag, &span, rules)?;
                    if rules.timestamps && is_timestamp_tag(tag) {
                        return Err(tag_error(tag, &span));
                    }
                    summary.tagged_key |= key && !tag.is_yaml_core_schema();
                    summary.tagged_null |= is_tagged_null(&value, style, tag);
                    continue;
                }
                if matches!(style, ScalarStyle::Plain { .. }) {
                    check_plain(&value, &span, rules)?;
                }
                if key
                    && matches!(style, ScalarStyle::Plain { .. })
                    && value == "<<"
                    && let Some(Frame::Mapping {
                        after_merge_key, ..
                    }) = stack.last_mut()
                {
                    *after_merge_key = true;
                }
            }
            Event::SequenceStart { tag, .. } => {
                summary.has_content = true;
                if let Some(tag) = &tag {
                    check_tag(tag, &span, rules)?;
                }
                // A list as a merge key's value is a merge list; a list
                // inside a merge list is refused (the library would flatten
                // it).
                let in_merge_list =
                    matches!(stack.last(), Some(Frame::Sequence { merge_list: true }));
                if in_merge_list && rules.strict_merge {
                    let (line, column) = position(&span, false);
                    return Err(Error::BadMerge { line, column });
                }
                stack.push(Frame::Sequence {
                    merge_list: merged && !in_merge_list,
                });
            }
            Event::MappingStart { tag, .. } => {
                summary.has_content = true;
                if let Some(tag) = &tag {
                    check_tag(tag, &span, rules)?;
                }
                stack.push(Frame::Mapping {
                    at_key: true,
                    after_merge_key: false,
                });
            }
            Event::SequenceEnd { .. } | Event::MappingEnd { .. } => {
                stack.pop();
            }
            Event::Alias { anchor_id: id, .. } => {
                summary.has_content = true;
                // An alias of a scalar is a scalar.
                if merged && rules.strict_merge && scalar_anchors.contains(&id) {
                    let (line, column) = position(&span, false);
                    return Err(Error::BadMerge { line, column });
                }
            }
            _ => {}
        }
    }
    Ok(summary)
}

/// Refuse every tag but the core-schema ones and the local tags in
/// `allowed_local` (names without the `!`).
pub fn tags(text: &str, allowed_local: &[&str]) -> Result<(), Error> {
    check(
        text,
        &Rules {
            tags: Some(allowed_local),
            ..Rules::default()
        },
    )
    .map(drop)
}

/// Refuse a plain integer with a leading zero (see
/// [`Rules::leading_zero_ints`]).
pub fn leading_zero_ints(text: &str) -> Result<(), Error> {
    check(
        text,
        &Rules {
            leading_zero_ints: true,
            ..Rules::default()
        },
    )
    .map(drop)
}

/// The first anchor or alias the parser sees in `text`, in document order.
///
/// This walk is the parser's events, not the text: an anchor is a `&name`
/// that defines one on a node, an alias a `*name` that uses one (an alias of
/// an anchor never defined counts too). A `*` or `&` in a comment, a quoted
/// string or the middle of a plain scalar (`*/6 * * *`, `groups[*]`, `a && b`)
/// is data and is not found. A merge key `<<: *base` is found at its alias.
///
/// A syntax error ends the walk quietly: an anchor or alias before it is
/// still found, otherwise the result is `None` and the parse that follows
/// reports the error.
#[must_use]
pub fn anchor_or_alias(text: &str) -> Option<AnchorAt> {
    let mut options = parser_options();
    options.emit_anchor_events = true;
    options.emit_unresolved_aliases = true;
    for item in Parser::new_from_str_with_options(text, options) {
        let Ok((event, span)) = item else { return None };
        let mark = match event {
            Event::Anchor { .. } => '&',
            Event::Alias { .. } | Event::UnresolvedAlias { .. } => '*',
            _ => continue,
        };
        let (line, column) = position(&span, false);
        return Some(AnchorAt {
            line: line as usize,
            column: column as usize,
            mark,
        });
    }
    None
}

/// The first key repeated in a mapping of `text` once every scalar key is
/// read as its text: a key that differs from an earlier one only in scalar
/// type (`true` and `"true"`, `123` and `"123"`, `~` and `"null"`, `0x1F` and
/// `"31"`) is the same key. A number is compared by its canonical text
/// (`1e3` is `1000.0`), a null is `null`, a boolean `true` or `false`; a tag
/// on a key is ignored, as every read ignores it. A collection key is
/// compared by its structure, never equal to a scalar one.
///
/// This walk is the parser's events only, independent of the deserializer's
/// own duplicate-key rule: it is what [`crate::yaml_guard`] refuses on. A
/// syntax error ends the walk (the parse that follows reports it).
pub fn duplicate_key(text: &str) -> Option<String> {
    first_duplicate(text, |_, text| Some(text))
}

/// The first key a read takes for a repeat of an earlier one, tags ignored:
/// as [`duplicate_key`], but an integer or a null key is not its quoted
/// spelling (`1` and `"1"`, `~` and `"null"` are two keys).
///
/// The deserializer applies the same rule itself, except to a key with a
/// local tag, which it never takes for its untagged twin
/// ([`Summary::tagged_key`]). A repeated `<<` is not reported: whether two
/// merge keys may stand in one mapping is the profile's to say.
pub(super) fn repeated_key(text: &str) -> Option<String> {
    first_duplicate(text, |kind, text| match kind {
        'i' | 'n' => Some(format!("\u{0}{kind}{text}")),
        _ => (text != "<<").then_some(text),
    })
    .map(|key| match key.strip_prefix(['\u{0}']) {
        Some(typed) if typed.starts_with(['i', 'n']) => typed[1..].to_owned(),
        _ => key,
    })
}

/// The first key of a mapping of `text` whose identity repeats an earlier
/// one's. `identity` makes a scalar key's identity of its kind and text
/// ([`scalar_key`]); `None` leaves the key out of the comparison.
fn first_duplicate(text: &str, identity: fn(char, String) -> Option<String>) -> Option<String> {
    use std::collections::{HashMap, HashSet};

    enum Frame {
        Mapping { at_key: bool, seen: HashSet<String> },
        Sequence,
    }
    // A collection key being read: its nesting depth and its text so far.
    struct Capture {
        depth: usize,
        text: String,
    }

    let mut stack: Vec<Frame> = Vec::new();
    let mut capture: Option<Capture> = None;
    // The text of each anchored scalar, for an alias used as a key.
    let mut anchors: HashMap<usize, String> = HashMap::new();
    let alias_text = |anchors: &HashMap<usize, String>, id: usize| {
        anchors
            .get(&id)
            .cloned()
            .unwrap_or_else(|| format!("\u{0}*{id}"))
    };
    for item in Parser::new_from_str_with_options(text, parser_options()) {
        let Ok((event, _)) = item else { break };
        if let Some(c) = capture.as_mut() {
            match &event {
                Event::SequenceStart { .. } => {
                    c.depth += 1;
                    c.text.push('[');
                }
                Event::MappingStart { .. } => {
                    c.depth += 1;
                    c.text.push('{');
                }
                Event::SequenceEnd { .. } => {
                    c.depth -= 1;
                    c.text.push(']');
                }
                Event::MappingEnd { .. } => {
                    c.depth -= 1;
                    c.text.push('}');
                }
                Event::Scalar {
                    value,
                    style,
                    anchor_id: anchor,
                    tag,
                    ..
                } => {
                    let (kind, t) = scalar_key(value, *style, tag.as_deref());
                    if *anchor != 0
                        && let Some(t) = identity(kind, t.clone())
                    {
                        anchors.insert(*anchor, t);
                    }
                    c.text.push_str(&format!("{kind}{t:?},"));
                }
                Event::Alias { anchor_id: id, .. } => {
                    c.text
                        .push_str(&format!("*{:?},", alias_text(&anchors, *id)));
                }
                _ => {}
            }
            if c.depth == 0 {
                let key = capture.take().map(|c| c.text).unwrap_or_default();
                if let Some(Frame::Mapping { seen, .. }) = stack.last_mut()
                    && !seen.insert(key.clone())
                {
                    return Some(key);
                }
            }
            continue;
        }
        let is_node = matches!(
            event,
            Event::Scalar { .. }
                | Event::SequenceStart { .. }
                | Event::MappingStart { .. }
                | Event::Alias { .. }
        );
        let key = match stack.last_mut() {
            Some(Frame::Mapping { at_key, .. }) if is_node => {
                let was_key = *at_key;
                *at_key = !was_key;
                was_key
            }
            _ => false,
        };
        let check = |stack: &mut Vec<Frame>, k: String| match stack.last_mut() {
            Some(Frame::Mapping { seen, .. }) => (!seen.insert(k.clone())).then_some(k),
            _ => None,
        };
        match event {
            Event::Scalar {
                value,
                style,
                anchor_id: anchor,
                tag,
                ..
            } => {
                let (kind, t) = scalar_key(&value, style, tag.as_deref());
                let t = identity(kind, t);
                if anchor != 0
                    && let Some(t) = &t
                {
                    anchors.insert(anchor, t.clone());
                }
                if key
                    && let Some(t) = t
                    && let Some(k) = check(&mut stack, t)
                {
                    return Some(k);
                }
            }
            Event::Alias { anchor_id: id, .. } if key => {
                if let Some(k) = check(&mut stack, alias_text(&anchors, id)) {
                    return Some(k);
                }
            }
            Event::SequenceStart { .. } if key => {
                capture = Some(Capture {
                    depth: 1,
                    text: "\u{0}[".into(),
                });
            }
            Event::MappingStart { .. } if key => {
                capture = Some(Capture {
                    depth: 1,
                    text: "\u{0}{".into(),
                });
            }
            Event::SequenceStart { .. } => stack.push(Frame::Sequence),
            Event::MappingStart { .. } => stack.push(Frame::Mapping {
                at_key: true,
                seen: HashSet::new(),
            }),
            Event::SequenceEnd { .. } | Event::MappingEnd { .. } => {
                stack.pop();
            }
            _ => {}
        }
    }
    None
}

/// A scalar key's kind (`n` null, `b` boolean, `i` integer, `f` float, `s`
/// string) and its text, as the core schema reads it ([`duplicate_key`]).
fn scalar_key(value: &str, style: ScalarStyle, tag: Option<&Tag>) -> (char, String) {
    let string = || ('s', value.to_owned());
    match tag {
        // The standalone `!` makes a string, as `!!str` does.
        Some(t) if t.is_yaml_core_schema_tag("str") || is_non_specific_tag(t) => {
            return string();
        }
        Some(t) if t.is_yaml_core_schema_tag("null") => return ('n', "null".into()),
        _ => {}
    }
    if !matches!(style, ScalarStyle::Plain { .. }) {
        return string();
    }
    match value {
        "~" | "null" | "Null" | "NULL" | "" => return ('n', "null".into()),
        "true" | "True" | "TRUE" => return ('b', "true".into()),
        "false" | "False" | "FALSE" => return ('b', "false".into()),
        ".inf" | ".Inf" | ".INF" | "+.inf" | "+.Inf" | "+.INF" => {
            return ('f', super::Number::from(f64::INFINITY).to_string());
        }
        "-.inf" | "-.Inf" | "-.INF" => {
            return ('f', super::Number::from(f64::NEG_INFINITY).to_string());
        }
        ".nan" | ".NaN" | ".NAN" => return ('f', super::Number::from(f64::NAN).to_string()),
        _ => {}
    }
    let (negative, rest) = match value.as_bytes().first() {
        Some(b'-') => (true, &value[1..]),
        Some(b'+') => (false, &value[1..]),
        _ => (false, value),
    };
    // The radix prefixes the reader takes, in either case.
    let radix_digits = |prefixes: [&str; 2]| prefixes.iter().find_map(|p| rest.strip_prefix(p));
    let int = if let Some(h) = radix_digits(["0x", "0X"]) {
        Some((16, h))
    } else if let Some(o) = radix_digits(["0o", "0O"]) {
        Some((8, o))
    } else if let Some(b) = radix_digits(["0b", "0B"]) {
        Some((2, b))
    } else if rest == "0" || (!rest.starts_with('0') && !rest.is_empty()) {
        Some((10, rest))
    } else {
        None
    };
    if let Some((radix, digits)) = int
        && !digits.is_empty()
        && digits.chars().all(|c| c.is_digit(radix))
    {
        return match i128::from_str_radix(digits, radix) {
            Ok(m) => ('i', (if negative { -m } else { m }).to_string()),
            Err(_) => string(),
        };
    }
    if is_float_spelling(rest)
        && let Ok(f) = value.parse::<f64>()
    {
        return ('f', super::Number::from(f).to_string());
    }
    string()
}

/// A node of a text that carries a tag other than a core-schema one
/// ([`tag_sites`]).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TagSite {
    /// Where the node is: each step from the root is a mapping key (its
    /// kind and text as [`duplicate_key`] compares keys: `s"a"`, `i"1"`) or
    /// a sequence index (`[0]`). A tag on a key itself ends with `?`.
    pub path: Vec<String>,
    /// The tag as written (`!reset`).
    pub tag: String,
}

impl TagSite {
    /// Whether `value` has a node at this site's path (for a tag on a key,
    /// whether it has the key).
    pub fn exists_in(&self, value: &super::Value) -> bool {
        use super::Value;
        let mut node = value;
        for step in &self.path {
            if step == "?" {
                return true;
            }
            let index = step
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .and_then(|s| s.parse::<usize>().ok());
            let next = match (node, index) {
                (Value::Sequence(items), Some(i)) => items.get(i),
                // A string key whose step needed no escape is its own text:
                // a keyed lookup. Any other key is compared step by step.
                (Value::Mapping(m), None) => match plain_string_step(step) {
                    Some(key) => m.get(key),
                    None => m
                        .iter()
                        .find(|(k, _)| key_step(k).as_deref() == Some(step.as_str()))
                        .map(|(_, v)| v),
                },
                _ => None,
            };
            match next {
                Some(v) => node = v,
                None => return false,
            }
        }
        true
    }
}

/// The string key of a step `s"text"` whose `Debug` quoting escaped nothing
/// (no `\` inside), which is then the key's text as it is.
fn plain_string_step(step: &str) -> Option<&str> {
    step.strip_prefix("s\"")
        .and_then(|s| s.strip_suffix('"'))
        .filter(|s| !s.contains('\\'))
}

/// The path step of a scalar mapping key, as [`tag_sites`] writes it from
/// the text (`None` for a collection key).
fn key_step(key: &super::Value) -> Option<String> {
    use super::Value;
    let (kind, text) = match key {
        Value::Null => ('n', "null".to_owned()),
        Value::Bool(b) => ('b', b.to_string()),
        Value::String(s) => ('s', s.clone()),
        Value::Number(n) => match (n.as_i64(), n.as_u64()) {
            (Some(i), _) => ('i', i.to_string()),
            (None, Some(u)) => ('i', u.to_string()),
            (None, None) => ('f', n.to_string()),
        },
        Value::Sequence(_) | Value::Mapping(_) => return None,
    };
    Some(format!("{kind}{text:?}"))
}

/// Every node of `text` with a tag other than a core-schema one, in document
/// order. The document model drops tags ([`super`], "Tags"), so a writer
/// that edits a text and checks the result against a [`super::Value`] uses
/// this to check that the edit kept every tag where it was. Nodes inside a
/// collection used as a mapping key are not visited.
///
/// A syntax error ends the walk (the parse that follows reports it).
pub fn tag_sites(text: &str) -> Vec<TagSite> {
    enum Frame {
        Mapping {
            step: Option<String>,
            at_key: bool,
            key: String,
        },
        Sequence {
            step: Option<String>,
            next: usize,
        },
    }
    fn path(stack: &[Frame], last: Option<String>) -> Vec<String> {
        stack
            .iter()
            .filter_map(|f| match f {
                Frame::Mapping { step, .. } | Frame::Sequence { step, .. } => step.clone(),
            })
            .chain(last)
            .collect()
    }
    let custom = |tag: &Option<std::borrow::Cow<'_, Tag>>| {
        tag.as_ref()
            .filter(|t| !t.is_yaml_core_schema())
            .map(|t| format!("{}{}", t.original_handle(), t.suffix()))
    };
    let mut sites = Vec::new();
    let mut stack: Vec<Frame> = Vec::new();
    // The depth inside a collection used as a key, whose nodes are skipped.
    let mut skip = 0usize;
    for item in Parser::new_from_str_with_options(text, parser_options()) {
        let Ok((event, _)) = item else { break };
        if skip > 0 {
            match event {
                Event::SequenceStart { .. } | Event::MappingStart { .. } => skip += 1,
                Event::SequenceEnd { .. } | Event::MappingEnd { .. } => skip -= 1,
                _ => {}
            }
            continue;
        }
        let (tag, collection) = match &event {
            Event::Scalar { tag, .. } => (custom(tag), false),
            Event::SequenceStart { tag, .. } | Event::MappingStart { tag, .. } => {
                (custom(tag), true)
            }
            Event::Alias { .. } => (None, false),
            Event::SequenceEnd { .. } | Event::MappingEnd { .. } => {
                stack.pop();
                continue;
            }
            _ => continue,
        };
        if let Some(Frame::Mapping {
            at_key: at_key @ true,
            key,
            ..
        }) = stack.last_mut()
        {
            *at_key = false;
            *key = match &event {
                Event::Scalar {
                    value,
                    style,
                    tag: t,
                    ..
                } => {
                    let (kind, text) = scalar_key(value, *style, t.as_deref());
                    format!("{kind}{text:?}")
                }
                Event::Alias { anchor_id: id, .. } => format!("*{id}"),
                _ => "{}".to_owned(),
            };
            let key = key.clone();
            if let Some(tag) = tag {
                let mut p = path(&stack, Some(key));
                p.push("?".to_owned());
                sites.push(TagSite { path: p, tag });
            }
            if collection {
                skip = 1;
            }
            continue;
        }
        // The step from the parent to this node; `None` for the root.
        let step = match stack.last_mut() {
            Some(Frame::Mapping { at_key, key, .. }) => {
                *at_key = true;
                Some(key.clone())
            }
            Some(Frame::Sequence { next, .. }) => {
                *next += 1;
                Some(format!("[{}]", *next - 1))
            }
            None => None,
        };
        if let Some(tag) = tag {
            sites.push(TagSite {
                path: path(&stack, step.clone()),
                tag,
            });
        }
        match event {
            Event::SequenceStart { .. } => stack.push(Frame::Sequence { step, next: 0 }),
            Event::MappingStart { .. } => stack.push(Frame::Mapping {
                step,
                at_key: true,
                key: String::new(),
            }),
            _ => {}
        }
    }
    sites
}

/// `(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?` without its sign, with a
/// `.` or an exponent (an integer spelling is not a float).
fn is_float_spelling(s: &str) -> bool {
    let (mantissa, exp) = match s.find(['e', 'E']) {
        Some(i) => (&s[..i], Some(&s[i + 1..])),
        None => (s, None),
    };
    let (int, frac) = match mantissa.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (mantissa, None),
    };
    let digits = |d: &str| d.bytes().all(|b| b.is_ascii_digit());
    let mantissa_ok = match frac {
        Some(f) => digits(int) && digits(f) && !(int.is_empty() && f.is_empty()),
        None => !int.is_empty() && digits(int),
    };
    let exp_ok = match exp {
        None => frac.is_some(),
        Some(e) => {
            let e = e.strip_prefix(['-', '+']).unwrap_or(e);
            !e.is_empty() && digits(e)
        }
    };
    mantissa_ok && exp_ok
}

/// 1-indexed (line, column) of a parser marker; its column is 0-indexed.
fn position(span: &Span, tag: bool) -> (u64, u64) {
    let marker = if tag {
        span.tag_start.unwrap_or(span.start)
    } else {
        span.start
    };
    (marker.line() as u64, marker.col() as u64 + 1)
}

fn check_tag(tag: &Tag, span: &Span, rules: &Rules<'_>) -> Result<(), Error> {
    let Some(allowed) = rules.tags else {
        return Ok(());
    };
    if tag.is_yaml_core_schema() || (tag.handle() == "!" && allowed.contains(&tag.suffix())) {
        return Ok(());
    }
    Err(tag_error(tag, span))
}

/// `!!timestamp`, however it is spelled.
fn is_timestamp_tag(tag: &Tag) -> bool {
    format!("{}{}", tag.handle(), tag.suffix()) == "tag:yaml.org,2002:timestamp"
}

/// Whether a scalar is a null whose tag the reader ignores: any tag but a
/// core-schema one, `!!binary`, `!!timestamp` and the standalone `!` (which
/// makes a string).
pub(super) fn is_tagged_null(value: &str, style: ScalarStyle, tag: &Tag) -> bool {
    matches!(style, ScalarStyle::Plain { .. })
        && matches!(value, "" | "~" | "null" | "Null" | "NULL")
        && !tag.is_yaml_core_schema()
        && !is_non_specific_tag(tag)
        && !is_timestamp_tag(tag)
        && format!("{}{}", tag.handle(), tag.suffix()) != "tag:yaml.org,2002:binary"
}

/// The tag `!` alone.
fn is_non_specific_tag(tag: &Tag) -> bool {
    format!("{}{}", tag.handle(), tag.suffix()) == "!"
}

fn tag_error(tag: &Tag, span: &Span) -> Error {
    let (line, column) = position(span, true);
    Error::Tag {
        tag: format!("{}{}", tag.original_handle(), tag.suffix()),
        line,
        column,
    }
}

fn check_plain(value: &str, span: &Span, rules: &Rules<'_>) -> Result<(), Error> {
    if rules.leading_zero_ints && is_leading_zero_int(value) {
        let (line, column) = position(span, false);
        return Err(Error::AmbiguousNumber {
            text: value.to_owned(),
            line,
            column,
        });
    }
    if rules.int_range && is_int_out_of_range(value) {
        let (line, column) = position(span, false);
        return Err(Error::IntOutOfRange { line, column });
    }
    Ok(())
}

/// `[-+]?0[0-9]+`.
fn is_leading_zero_int(s: &str) -> bool {
    let digits = s.strip_prefix(['+', '-']).unwrap_or(s);
    digits.len() > 1 && digits.starts_with('0') && digits.bytes().all(|b| b.is_ascii_digit())
}

/// A YAML 1.2 core-schema integer spelling (`[-+]?[0-9]+` without a leading
/// zero, `[-+]?0x[0-9a-fA-F]+`, `[-+]?0o[0-7]+`), or a binary one
/// (`[-+]?0b[01]+`), whose value fits neither `u64` nor (negative) `i64`.
fn is_int_out_of_range(s: &str) -> bool {
    let (negative, rest) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let (radix, digits) = if let Some(h) = rest.strip_prefix("0x") {
        (16, h)
    } else if let Some(b) = rest.strip_prefix("0b") {
        (2, b)
    } else if let Some(o) = rest.strip_prefix("0o") {
        (8, o)
    } else if rest.len() > 1 && rest.starts_with('0') {
        // A leading zero makes it a string, not an integer.
        return false;
    } else {
        (10, rest)
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return false;
    }
    match u128::from_str_radix(digits, radix) {
        // Too many digits even for u128.
        Err(_) => true,
        Ok(m) if negative => m > i64::MIN.unsigned_abs() as u128,
        Ok(m) => m > u128::from(u64::MAX),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchors_and_aliases_are_found_by_events_with_their_position() {
        let at = |t: &str| anchor_or_alias(t).map(|a| (a.line, a.column, a.mark));
        assert_eq!(at("a: &x 1\nb: *x\n"), Some((1, 4, '&')));
        assert_eq!(at("a: 1\nb: &y 2\nc: *y\n"), Some((2, 4, '&')));
        assert_eq!(at("x: &d [1]\ny: *d\n"), Some((1, 4, '&')));
        assert_eq!(at("x: &d {a: 1}\n"), Some((1, 4, '&')));
        assert_eq!(at("- &x 1\n- *x\n"), Some((1, 3, '&')));
        assert_eq!(at("[ &x 1, *x ]"), Some((1, 3, '&')));
        assert_eq!(at("base: &b {a: 1}\nm:\n  <<: *b\n"), Some((1, 7, '&')));
        // an anchor on a key
        assert_eq!(at("&k a: 1\n"), Some((1, 1, '&')));
        // an alias as a merge key's value
        assert_eq!(at("m:\n  <<: *b\n"), Some((2, 7, '*')));
    }

    #[test]
    fn the_characters_in_comments_scalars_and_strings_are_not_anchors_or_aliases() {
        for ok in [
            "# the *arr stack and &friends\na: 1\n",
            "a: 1 # *x &y\n",
            "a: \"*x &y\"\n",
            "a: '*x &y'\n",
            "env:\n  - SPEEDTEST_SCHEDULE=0 */6 * * *\n",
            "env:\n  - GF_ROLE=contains(groups[*], 'admins') && 'Admin' || 'Viewer'\n",
            "a: x && y\n",
            "a: x &y\n",
            "a: x *y\n",
            "a: |\n  *x &y\n  */6 * * *\n",
            "a: >\n  *x &y\n",
            "p: /**/x\n",
            "a&b: a*b\n",
            "a: [x*, y&]\n",
        ] {
            assert_eq!(anchor_or_alias(ok), None, "{ok:?}");
        }
    }

    #[test]
    fn an_alias_of_an_unknown_anchor_is_an_alias_and_a_syntax_error_alone_is_none() {
        assert_eq!(
            anchor_or_alias("a: *nope\n").map(|a| (a.line, a.column, a.mark)),
            Some((1, 4, '*'))
        );
        assert_eq!(anchor_or_alias("a: [\n"), None);
        assert_eq!(anchor_or_alias("a: \"x\n"), None);
        assert_eq!(anchor_or_alias(""), None);
    }

    #[test]
    fn duplicate_keys_by_text() {
        let dup = |t: &str| duplicate_key(t);
        assert_eq!(dup("{true: a, \"true\": b}").as_deref(), Some("true"));
        assert_eq!(dup("{0x1F: a, \"31\": b}").as_deref(), Some("31"));
        // every integer spelling the reader takes is its value: binary, and
        // a prefix in either case
        assert_eq!(dup("{0b11: a, 3: b}").as_deref(), Some("3"));
        assert_eq!(dup("{0B11: a, \"3\": b}").as_deref(), Some("3"));
        assert_eq!(dup("{-0b11: a, -3: b}").as_deref(), Some("-3"));
        assert_eq!(dup("{0X1F: a, 31: b}").as_deref(), Some("31"));
        assert_eq!(dup("{0O7: a, 7: b}").as_deref(), Some("7"));
        assert_eq!(dup("{1e3: a, \"1000.0\": b}").as_deref(), Some("1000.0"));
        assert_eq!(dup("{~: a, \"null\": b}").as_deref(), Some("null"));
        assert_eq!(dup("{!!str 1: a, \"1\": b}").as_deref(), Some("1"));
        assert_eq!(dup("{!foo a: 1, a: 2}").as_deref(), Some("a"));
        assert_eq!(dup("l:\n- {x: 1, x: 2}\n").as_deref(), Some("x"));
        // an alias key is its anchor's text
        assert_eq!(dup("a: &k x\nm: {*k : 1, x: 2}\n").as_deref(), Some("x"));
        // a collection key is its structure, never a scalar's text
        assert!(dup("{[1]: a, [1]: b}").is_some());
        assert_eq!(dup("{[1]: a, \"[1]\": b}"), None);
        assert_eq!(dup("{[1]: a, [\"1\"]: b}"), None);
        for t in [
            "{0x1F: a, \"0x1F\": b}",
            "{1: a, 1.0: b}",
            "{yes: a, true: b}",
            "{\"\": a, ~: b}",
            "{1: a, 01: b}",
            "{1_000: a, \"1000\": b}",
            // not an integer: no digits, or a digit outside the radix
            "{0b: a, \"0\": b}",
            "{0b2: a, 2: b}",
            "a: 1\nb:\n  a: 2\n",
            "",
        ] {
            assert_eq!(dup(t), None, "{t:?}");
        }
    }

    #[test]
    fn a_merge_of_a_scalar_is_a_bad_merge() {
        let strict = Rules {
            strict_merge: true,
            ..Rules::default()
        };
        for t in [
            "m:\n  <<: 5\n",
            "m:\n  <<: x\n",
            "m:\n  <<: !!str x\n",
            "m:\n  <<: [{a: 1}, 1]\n",
            "s: &s x\nm:\n  <<: *s\n",
        ] {
            assert!(
                matches!(check(t, &strict), Err(Error::BadMerge { .. })),
                "{t:?}"
            );
        }
        // a mapping, a list of mappings or an alias of one is a merge
        for t in [
            "m:\n  <<: {a: 1}\n",
            "m:\n  <<: [{a: 1}, {b: 2}]\n",
            "b: &b {a: 1}\nm:\n  <<: *b\n",
            "m:\n  a: <<\n",
        ] {
            assert!(check(t, &strict).is_ok(), "{t:?}");
        }
    }

    fn content(text: &str) -> bool {
        check(text, &Rules::default()).unwrap().has_content
    }

    fn tag_err(text: &str) -> (String, u64, u64) {
        match tags(text, &["override", "reset"]) {
            Err(Error::Tag { tag, line, column }) => (tag, line, column),
            other => panic!("{text:?}: {other:?}"),
        }
    }

    #[test]
    fn content_is_any_node_but_an_empty_root() {
        for text in [
            "",
            "\n\n",
            "   ",
            "# c\n",
            "---",
            "---\n",
            "--- # c\n",
            "...\n",
        ] {
            assert!(!content(text), "{text:?}");
        }
        for text in [
            "~", "null", "''", "\"\"", "a", "a: 1", "[]", "{}", "- x", "!!null", "&a x",
        ] {
            assert!(content(text), "{text:?}");
        }
        // a BOM alone is no content either
        assert!(!content("\u{feff}"));
        assert!(content("\u{feff}a: 1\n"));
    }

    #[test]
    fn allowed_and_core_tags_pass() {
        for text in [
            "a: !override [x]\n",
            "a: !reset null\n",
            "!override\na: 1\n",
            "a: !!str 1\n",
            "a: !!int 1\n",
            "a: !!float 1\n",
            "a: !!bool true\n",
            "a: !!null ~\n",
            "a: !!map {}\n",
            "a: !!seq []\n",
            "a: !<tag:yaml.org,2002:str> x\n",
            "a: plain\n",
        ] {
            tags(text, &["override", "reset"]).unwrap_or_else(|e| panic!("{text:?}: {e}"));
        }
    }

    #[test]
    fn other_tags_are_refused_wherever_they_are() {
        assert_eq!(tag_err("a: !foo 1\n"), ("!foo".into(), 1, 4));
        assert_eq!(tag_err("!foo\nservices: {}\n").0, "!foo");
        assert_eq!(tag_err("services:\n  !foo a: x\n"), ("!foo".into(), 2, 3));
        assert_eq!(tag_err("a: [x, !foo y]\n").0, "!foo");
        assert_eq!(tag_err("a: !foo {b: 1}\n").0, "!foo");
        assert_eq!(tag_err("a: !foo\n  - x\n").0, "!foo");
        // a non-core `!!` tag, a global tag and a local tag of another name
        assert_eq!(tag_err("a: !!binary aGk=\n").0, "!!binary");
        assert_eq!(tag_err("a: !!timestamp 2001-01-01\n").0, "!!timestamp");
        assert_eq!(tag_err("a: !overrides x\n").0, "!overrides");
        // the non-specific tag `!` is not an allowed name
        assert!(tags("a: ! x\n", &["override"]).is_err());
        // without a restriction every tag passes
        check("a: !foo 1\n", &Rules::default()).unwrap();
    }

    #[test]
    fn a_syntax_error_ends_the_walk_quietly() {
        assert!(check("a: [", &Rules::default()).is_ok());
        // a tag before the error is still refused
        assert!(tags("a: !foo x\nb: [", &[]).is_err());
    }

    #[test]
    fn leading_zero_integers_are_refused_when_plain() {
        for text in ["a: 0644\n", "a: -007\n", "a: +00\n", "- 010\n", "0644"] {
            match leading_zero_ints(text) {
                Err(Error::AmbiguousNumber { text: t, .. }) => {
                    assert!(text.contains(&t), "{text:?}: {t}")
                }
                other => panic!("{text:?}: {other:?}"),
            }
        }
        match leading_zero_ints("x: 1\ny: 0644\n") {
            Err(e) => assert_eq!((e.line(), e.column()), (Some(2), Some(4))),
            Ok(()) => panic!("refused"),
        }
        for text in [
            "a: 0\n",
            "a: 644\n",
            "a: '0644'\n",
            "a: \"0644\"\n",
            "a: !!str 0644\n",
            "a: 0x1F\n",
            "a: 0o17\n",
            "a: 0.5\n",
            "a: 00.5\n",
            "a: 01e2\n",
            "a: 0644x\n",
            "a: |\n  0644\n",
        ] {
            leading_zero_ints(text).unwrap_or_else(|e| panic!("{text:?}: {e}"));
        }
    }

    #[test]
    fn integers_past_64_bits_are_refused_when_asked() {
        let rules = Rules {
            int_range: true,
            ..Rules::default()
        };
        for text in [
            "a: 18446744073709551616\n",
            "a: -9223372036854775809\n",
            "a: 0x10000000000000000\n",
            "a: 0o2000000000000000000000\n",
            "a: 99999999999999999999999999999999999999999999999\n",
            "a: +18446744073709551616\n",
        ] {
            assert!(
                matches!(check(text, &rules), Err(Error::IntOutOfRange { .. })),
                "{text:?}"
            );
        }
        for text in [
            "a: 18446744073709551615\n",
            "a: -9223372036854775808\n",
            "a: 0xFFFFFFFFFFFFFFFF\n",
            "a: '18446744073709551616'\n",
            "a: 018446744073709551616\n",
            "a: 1e400\n",
            "a: 18446744073709551616.0\n",
            "a: 1_000_000_000_000_000_000_000\n",
        ] {
            check(text, &rules).unwrap_or_else(|e| panic!("{text:?}: {e}"));
        }
    }

    /// A syntax error ends a walk quietly, so a walk that stopped at a
    /// comment cap would miss what it looks for instead of failing: every
    /// finding below sits after a run of comments the parser looks ahead
    /// through. The run is longer than the parser's default cap on buffered
    /// comments, with emission on.
    fn after_comments(first: &str, rest: &str) -> String {
        let cap = Options::default().max_buffered_comment_events;
        let run: String = (0..cap + 50).map(|i| format!("  # note {i}\n")).collect();
        format!("{first}{run}{rest}")
    }

    #[test]
    fn every_walk_reads_past_a_long_run_of_comments() {
        let anchored = after_comments("a:\n", "  b: &x 1\n");
        assert_eq!(anchor_or_alias(&anchored).map(|a| a.mark), Some('&'));

        let repeated = after_comments("a:\n", "  b: 1\n  b: 2\n");
        assert_eq!(duplicate_key(&repeated).as_deref(), Some("b"));

        let tagged = after_comments("a:\n", "  b: !t x\n");
        assert_eq!(tag_sites(&tagged).len(), 1);
        assert!(tags(&tagged, &[]).is_err());

        let octal = after_comments("a:\n", "  mode: 0644\n");
        assert!(leading_zero_ints(&octal).is_err());

        let plain = after_comments("a:\n", "  b: 1\n");
        assert!(anchor_or_alias(&plain).is_none());
        assert!(duplicate_key(&plain).is_none());
        assert!(
            check(&plain, &Rules::default())
                .expect("no rule")
                .has_content
        );
    }
}
