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
//! always follows the pre-pass reports it, with its position. What the walk
//! found before the error still counts.

use serde_saphyr::granit_parser::{Event, Parser, ScalarStyle, Span, Tag};

use super::Error;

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
    /// Refuse a plain, untagged integer (decimal, `0x` or `0o`) outside the
    /// `i64`/`u64` range, which the deserializer would otherwise read as a
    /// float.
    pub int_range: bool,
    /// Refuse a merge key `<<` (plain, untagged) whose value is null
    /// (`<<: ~`, `<<:`), or a list holding a null (`<<: [~]`) or a list
    /// (`<<: [[*a]]`), which the deserializer would read as merging nothing,
    /// or flatten. Its other refusals (a scalar, a list holding another
    /// non-mapping) are the deserializer's own.
    pub strict_merge: bool,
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
        }
    }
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
    style == ScalarStyle::Plain && value == "~" && span.start.index() == span.end.index()
}

/// A plain, untagged scalar the core schema reads as null.
fn is_null_scalar(value: &str, style: ScalarStyle, span: &Span) -> bool {
    style == ScalarStyle::Plain
        && (matches!(value, "~" | "null" | "Null" | "NULL" | "")
            || is_empty_node(value, style, span))
}

/// What the pre-pass found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Summary {
    /// The document has a node: anything but an empty, whitespace or
    /// comment-only text or a bare `---`. `~` and `null` are content.
    pub has_content: bool,
}

/// Walk `text` once and apply `rules`.
pub fn check(text: &str, rules: &Rules<'_>) -> Result<Summary, Error> {
    let mut summary = Summary { has_content: false };
    let mut stack: Vec<Frame> = Vec::new();
    for item in Parser::new_from_str(text) {
        // A syntax error is the deserializer's to report.
        let Ok((event, span)) = item else { break };
        // A node event: the position it fills in its parent decides what
        // the merge rule makes of it. `merged`: the node is merged into a
        // mapping (a merge key's value, or an item of a merge list).
        let is_node = matches!(
            event,
            Event::Scalar(..)
                | Event::SequenceStart(..)
                | Event::MappingStart(..)
                | Event::Alias(_)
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
            Event::Scalar(value, style, anchor, tag) => {
                // An empty node as the whole document is no content.
                let empty_root = stack.is_empty()
                    && anchor == 0
                    && tag.is_none()
                    && is_empty_node(&value, style, &span);
                if !empty_root {
                    summary.has_content = true;
                }
                if let Some(tag) = &tag {
                    check_tag(tag, &span, rules)?;
                    continue;
                }
                if style == ScalarStyle::Plain {
                    check_plain(&value, &span, rules)?;
                }
                if key
                    && style == ScalarStyle::Plain
                    && value == "<<"
                    && let Some(Frame::Mapping {
                        after_merge_key, ..
                    }) = stack.last_mut()
                {
                    *after_merge_key = true;
                }
                if merged && rules.strict_merge && is_null_scalar(&value, style, &span) {
                    let (line, column) = position(&span, false);
                    return Err(Error::BadMerge { line, column });
                }
            }
            Event::SequenceStart(_, _, tag) => {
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
            Event::MappingStart(_, _, tag) => {
                summary.has_content = true;
                if let Some(tag) = &tag {
                    check_tag(tag, &span, rules)?;
                }
                stack.push(Frame::Mapping {
                    at_key: true,
                    after_merge_key: false,
                });
            }
            Event::SequenceEnd | Event::MappingEnd => {
                stack.pop();
            }
            Event::Alias(_) => summary.has_content = true,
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
    let (line, column) = position(span, true);
    Err(Error::Tag {
        tag: format!("{}{}", tag.original_handle(), tag.suffix()),
        line,
        column,
    })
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
/// zero, `[-+]?0x[0-9a-fA-F]+`, `[-+]?0o[0-7]+`) whose value fits neither
/// `u64` nor (negative) `i64`.
fn is_int_out_of_range(s: &str) -> bool {
    let (negative, rest) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let (radix, digits) = if let Some(h) = rest.strip_prefix("0x") {
        (16, h)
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
}
