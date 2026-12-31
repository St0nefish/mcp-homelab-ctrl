//! Rewriting single scalars of a text before it is read, each in place.
//!
//! The library has one switch per read for how a number may be spelled, and
//! takes a null with a local tag for a value. Where one scalar must be read
//! otherwise, that scalar alone is respelled in the text: no other scalar
//! reads differently for it. A respelling has as many characters as what it
//! replaces and keeps its line breaks, so every position in the text, and in
//! an error, stays what it was.

use serde_saphyr::granit_parser::{Event, Parser};

use super::scan::{is_tagged_null, parser_options};

/// `text` with every null that carries a tag the reader ignores written as a
/// plain `~` ([`is_tagged_null`]): `!reset null` as `~`. An anchor on the
/// node is kept. A text with a syntax error is returned as it is, for the
/// parse that follows to refuse: respelled, it could pass.
pub(super) fn tagged_nulls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut done = 0;
    for item in Parser::new_from_str_with_options(text, parser_options()) {
        let Ok((event, span)) = item else {
            return text.to_owned();
        };
        let Event::Scalar {
            value,
            style,
            tag: Some(tag),
            ..
        } = &event
        else {
            continue;
        };
        if !is_tagged_null(value, *style, tag) {
            continue;
        }
        let Some((start, tag_end, value_start, end)) = (|| {
            let tag = span.tag_span()?.byte_range()?;
            let value = span.byte_range()?;
            Some((tag.start, tag.end, value.start, value.end))
        })() else {
            continue;
        };
        // An empty value's span may stand before an anchor, or be the tag's.
        let between = text
            .get(tag_end..value_start.max(tag_end))
            .unwrap_or_default();
        let end = end.max(tag_end);
        if start < done {
            continue;
        }
        out.push_str(&text[done..start]);
        let anchor = between
            .split_ascii_whitespace()
            .next()
            .filter(|word| word.starts_with('&'));
        match anchor {
            None => push_padded(&mut out, "~", &text[start..end]),
            // An anchor on a later line than the tag stays there: only the
            // tag goes.
            Some(_) if between.trim_end().contains(['\n', '\r']) => {
                push_padded(&mut out, "", &text[start..tag_end]);
                done = tag_end;
                continue;
            }
            Some(a) => push_padded(&mut out, &format!("{a} ~"), &text[start..end]),
        }
        done = end;
    }
    out.push_str(&text[done..]);
    out
}

/// `text` with the number that starts at byte `at` spelled without
/// underscores and with a lower-case radix prefix, or `None` when no such
/// number stands there.
pub(super) fn number(text: &str, at: usize) -> Option<String> {
    let rest = text.get(at..)?;
    let quote = rest.chars().next().filter(|c| matches!(c, '"' | '\''));
    let body = &rest[quote.map_or(0, char::len_utf8)..];
    let len = body
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '+' | '-' | '.')))
        .unwrap_or(body.len());
    let old = &body[..len];
    // A quoted number must be all the quotes hold.
    if quote.is_some_and(|q| !body[len..].starts_with(q)) {
        return None;
    }
    let plain = old.replace('_', "");
    let digits = plain.trim_start_matches(['+', '-']);
    let sign = &plain[..plain.len() - digits.len()];
    let new = match digits.get(..2) {
        Some(prefix @ ("0X" | "0O" | "0B")) => {
            format!("{sign}{}{}", prefix.to_ascii_lowercase(), &digits[2..])
        }
        _ => plain.clone(),
    };
    if new == old || new.is_empty() {
        return None;
    }
    let mut out = String::with_capacity(text.len());
    out.push_str(&text[..at]);
    match quote {
        Some(q) => push_padded(&mut out, &format!("{q}{new}{q}"), &rest[..len + 2]),
        None => push_padded(&mut out, &new, old),
    }
    out.push_str(&rest[len + if quote.is_some() { 2 } else { 0 }..]);
    Some(out)
}

/// Push `new`, then a space for each character `old` has more, its line
/// breaks kept. `new` has no more characters than the first line of `old`.
fn push_padded(out: &mut String, new: &str, old: &str) {
    out.push_str(new);
    out.extend(old.chars().skip(new.chars().count()).map(|c| match c {
        '\n' | '\r' => c,
        _ => ' ',
    }));
}
