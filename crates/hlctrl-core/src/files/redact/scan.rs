//! Span scanning: where each value scalar of a document sits in its source
//! text, byte-exact, so it can be masked or replaced without re-serializing
//! the document.
//!
//! The YAML parser reports spans, but not all of them are exact (see
//! [`YamlScanner`]); every span this module hands out has been re-derived from
//! the source text where the parser's own is unreliable. Anything this module
//! cannot place exactly is an error, never a best guess: a wrong span is how a
//! secret ends up half-masked.

use std::ops::Range;

use saphyr_parser::{Event, Parser, ScalarStyle as SaphyrStyle, ScanError, Span};

use super::PathPart;
use super::path::format_path;
use crate::error::HlError;

/// How a scalar is written in the source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScalarStyle {
    Plain,
    SingleQuoted,
    DoubleQuoted,
    /// `|` block.
    Literal,
    /// `>` block.
    Folded,
}

/// What a scanned value node is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    /// An ordinary scalar value.
    Scalar(ScalarStyle),
    /// A bare Go-template value (`key: {{ secret "/x" | mindent 10 "|" }}`),
    /// which YAML would otherwise read as nested flow mappings. Its `value`
    /// is its source text.
    BareTemplate,
}

/// The source text a node occupies, in the form every rewrite uses.
///
/// Masking and splicing both go through [`Region::edits`], so the two can
/// never disagree about what "the value's text" is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Region {
    /// The node's whole text: a plain scalar, a quoted scalar including both
    /// quotes, or a bare template.
    Inline(Range<usize>),
    /// A block scalar (`|`/`>`). `header` is the indicator token with its
    /// chomping/indentation indicators (`|`, `>-`, `|+2`); `body` runs from
    /// the line ending that closes the header line to the end of the last
    /// content line (its own line ending, trailing blank lines and trailing
    /// less-indented comments excluded).
    ///
    /// Replacing `header` with a flow scalar and deleting `body` turns
    /// `key: |  # c\n  a\n  b\nnext: 1` into `key: NEW  # c\nnext: 1`.
    Block {
        header: Range<usize>,
        body: Range<usize>,
    },
}

impl Region {
    /// The edits that replace this node's text with `replacement`.
    pub(crate) fn edits(&self, replacement: &str) -> Vec<(Range<usize>, String)> {
        match self {
            Region::Inline(r) => vec![(r.clone(), replacement.to_string())],
            Region::Block { header, body } => vec![
                (header.clone(), replacement.to_string()),
                (body.clone(), String::new()),
            ],
        }
    }
}

/// One value node of a document (never a mapping key).
///
/// `Debug` omits `value`, which may be a secret.
#[derive(Clone, PartialEq, Eq)]
pub struct ScalarNode {
    /// Keys and indices from the root.
    pub path: Vec<PathPart>,
    /// The node's text in the source, byte offsets. For a block scalar this
    /// is the content, from the first content character.
    pub span: Range<usize>,
    /// The parsed value (a bare template's source text).
    pub value: String,
    pub kind: NodeKind,
    /// What a rewrite replaces. `None` only for a block scalar with no
    /// non-blank content, whose placement the parser does not report
    /// reliably; such a node holds nothing to hide and cannot be rewritten.
    pub region: Option<Region>,
    /// The parser's id of the anchor (`&name`) on this node; `0` for none.
    /// Ids number anchor *definitions* in document order, so only "anchored
    /// or not" is comparable across two versions of a document.
    pub anchor: usize,
    /// The node's explicit tag (`!!binary`, `!secret`), handle and suffix.
    pub tag: Option<String>,
}

/// An alias (`*name`) in value position. Its text is only the anchor's name,
/// but what it *means* is the anchored node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AliasNode {
    pub path: Vec<PathPart>,
    /// The id of the anchor it refers to.
    pub target: usize,
    /// The alias token's text (`*name`), byte offsets.
    pub span: Range<usize>,
}

/// An anchor definition: the parser's id and the path of the node (scalar
/// or collection) it is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorDef {
    pub id: usize,
    pub path: Vec<PathPart>,
}

/// Everything [`SpanScanner::scan`] finds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scanned {
    /// Every value scalar, in document order.
    pub nodes: Vec<ScalarNode>,
    /// Every anchor on a value node, scalar or collection.
    pub anchors: Vec<AnchorDef>,
    /// Every alias in value position.
    pub aliases: Vec<AliasNode>,
}

impl std::fmt::Debug for ScalarNode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScalarNode")
            .field("path", &format_path(&self.path))
            .field("span", &self.span)
            .field("value_len", &self.value.len())
            .field("kind", &self.kind)
            .field("region", &self.region)
            .field("anchor", &self.anchor)
            .field("tag", &self.tag)
            .finish()
    }
}

/// The documents a redacted file may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Yaml,
    Json,
}

impl Format {
    /// The format of `path`, by extension.
    ///
    /// # Errors
    ///
    /// [`HlError::Denied`] for anything but `.yml`, `.yaml` and `.json`.
    pub fn from_path(path: &str) -> Result<Self, HlError> {
        let name = path.rsplit('/').next().unwrap_or(path);
        let ext = name
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .unwrap_or_default();
        match ext.as_str() {
            "yml" | "yaml" => Ok(Format::Yaml),
            "json" => Ok(Format::Json),
            _ => Err(HlError::Denied {
                data: Default::default(),
                message: format!("unsupported format for redacted file: {path}"),
            }),
        }
    }

    /// The scanner for this format.
    pub fn scanner(self) -> &'static dyn SpanScanner {
        // JSON is YAML 1.2 flow syntax; one scanner serves both.
        &YamlScanner
    }
}

/// Finds every value node of a document with its exact source placement.
pub trait SpanScanner {
    /// # Errors
    ///
    /// [`HlError::Denied`] when the document does not parse or uses a
    /// construct this scanner cannot place exactly. The message never quotes
    /// document content.
    fn scan(&self, src: &str) -> Result<Scanned, HlError>;
}

/// `saphyr-parser` event walker.
///
/// Parser facts this relies on (re-checked by this module's and the redaction
/// fixture tests on every parser upgrade):
/// - `Marker::index()` is a *character* offset, not a byte offset.
/// - A node's span starts at its first property (`&anchor`, `!tag`) when it has
///   any, not at the value; [`skip_properties`] finds the value, and for a
///   block scalar [`block_content_start`] finds its first content character.
/// - Plain scalar spans are exact once the properties are skipped.
/// - Quoted scalar spans start exactly at the opening quote but may run past
///   the closing one (over trailing spaces, a comment, a flow comma), so the
///   end is re-found by scanning for the closing quote.
/// - Block scalar spans start at the header indicator (`|` or `>`), or at the
///   first property, and end at the start of the next token's line (exact at
///   end of input); the first content character, the header token and the
///   content end are re-derived from the text. A span that does not start at
///   a header is refused, not guessed at.
pub struct YamlScanner;

enum Ctx {
    Map { expect_key: bool, key: String },
    Seq { idx: usize },
}

fn refuse(message: impl Into<String>) -> HlError {
    HlError::Denied {
        data: Default::default(),
        message: message.into(),
    }
}

fn path_of(stack: &[Ctx]) -> Vec<PathPart> {
    stack
        .iter()
        .map(|c| match c {
            Ctx::Map { key, .. } => PathPart::Key(key.clone()),
            Ctx::Seq { idx } => PathPart::Index(*idx),
        })
        .collect()
}

fn value_done(stack: &mut [Ctx]) {
    match stack.last_mut() {
        Some(Ctx::Map { expect_key, .. }) => *expect_key = true,
        Some(Ctx::Seq { idx }) => *idx += 1,
        None => {}
    }
}

fn in_key_position(stack: &[Ctx]) -> bool {
    matches!(
        stack.last(),
        Some(Ctx::Map {
            expect_key: true,
            ..
        })
    )
}

/// A parse error, without the parser's message where that message can quote
/// a character of the document.
fn parse_error(e: &ScanError) -> HlError {
    let info = e.info();
    let info = if info.starts_with("unexpected character") {
        "unexpected character"
    } else {
        info
    };
    let m = e.marker();
    refuse(format!(
        "redacted file does not parse (line {}, column {}): {info}",
        m.line(),
        m.col() + 1
    ))
}

/// Character offset → byte offset, for one source text.
struct ByteIndex(Vec<usize>);

impl ByteIndex {
    fn new(src: &str) -> Self {
        let mut v: Vec<usize> = src.char_indices().map(|(b, _)| b).collect();
        v.push(src.len());
        Self(v)
    }

    fn byte(&self, char_idx: usize) -> Result<usize, HlError> {
        self.0
            .get(char_idx)
            .copied()
            .ok_or_else(|| refuse("redacted file: parser reported an offset past the end"))
    }

    fn span(&self, s: &Span) -> Result<Range<usize>, HlError> {
        let (a, b) = (self.byte(s.start.index())?, self.byte(s.end.index())?);
        if a > b {
            return Err(refuse("redacted file: parser reported an inverted span"));
        }
        Ok(a..b)
    }
}

/// Whether `text` is exactly one Go-template action: `{{ … }}` with no other
/// brace inside, surrounding whitespace aside.
pub(crate) fn is_strict_template(text: &str) -> bool {
    let t = text.trim();
    t.len() >= 4
        && t.starts_with("{{")
        && t.ends_with("}}")
        && !t[2..t.len() - 2].contains(['{', '}'])
}

impl SpanScanner for YamlScanner {
    fn scan(&self, src: &str) -> Result<Scanned, HlError> {
        let idx = ByteIndex::new(src);
        let mut stack: Vec<Ctx> = Vec::new();
        let mut nodes = Vec::new();
        let mut anchors = Vec::new();
        let mut aliases = Vec::new();
        let mut documents = 0usize;
        let mut parser = Parser::new_from_str(src);

        while let Some(item) = parser.next() {
            let (event, span) = item.map_err(|e| parse_error(&e))?;
            match event {
                Event::StreamStart | Event::StreamEnd | Event::DocumentEnd | Event::Nothing => {}
                Event::DocumentStart(_) => {
                    documents += 1;
                    if documents > 1 {
                        return Err(refuse(
                            "redacted file holds more than one YAML document; \
                             multi-document files are not supported",
                        ));
                    }
                }
                Event::MappingStart(anchor, ref tag) | Event::SequenceStart(anchor, ref tag) => {
                    if in_key_position(&stack) {
                        return Err(refuse(format!(
                            "redacted file has a non-scalar mapping key under {}",
                            format_path(&path_of(&stack))
                        )));
                    }
                    let mut start = idx.byte(span.start.index())?;
                    if anchor != 0 || tag.is_some() {
                        start = skip_properties(src, start);
                    }
                    if src[start..].starts_with("{{") {
                        let end = skip_collection(&mut parser, &idx)?;
                        let path = path_of(&stack);
                        let text = &src[start..end];
                        if !is_strict_template(text) {
                            return Err(refuse(format!(
                                "redacted file: unsupported template construct at {}",
                                format_path(&path)
                            )));
                        }
                        nodes.push(ScalarNode {
                            path,
                            span: start..end,
                            value: text.to_string(),
                            kind: NodeKind::BareTemplate,
                            region: Some(Region::Inline(start..end)),
                            anchor,
                            tag: None,
                        });
                        if anchor != 0 {
                            anchors.push(AnchorDef {
                                id: anchor,
                                path: path_of(&stack),
                            });
                        }
                        value_done(&mut stack);
                        continue;
                    }
                    if anchor != 0 {
                        anchors.push(AnchorDef {
                            id: anchor,
                            path: path_of(&stack),
                        });
                    }
                    if matches!(event, Event::MappingStart(..)) {
                        stack.push(Ctx::Map {
                            expect_key: true,
                            key: String::new(),
                        });
                    } else {
                        stack.push(Ctx::Seq { idx: 0 });
                    }
                }
                Event::MappingEnd | Event::SequenceEnd => {
                    stack.pop();
                    value_done(&mut stack);
                }
                Event::Alias(target) => {
                    if in_key_position(&stack) {
                        return Err(refuse(format!(
                            "redacted file has an alias as a mapping key under {}",
                            format_path(&path_of(&stack))
                        )));
                    }
                    let start = idx.byte(span.start.index())?;
                    let end = alias_end(src, start).ok_or_else(|| {
                        refuse(format!(
                            "redacted file: cannot place alias at {}",
                            format_path(&path_of(&stack))
                        ))
                    })?;
                    aliases.push(AliasNode {
                        path: path_of(&stack),
                        target,
                        span: start..end,
                    });
                    value_done(&mut stack);
                }
                Event::Scalar(value, style, anchor, tag) => {
                    if in_key_position(&stack) {
                        if let Some(Ctx::Map { expect_key, key }) = stack.last_mut() {
                            *key = value.to_string();
                            *expect_key = false;
                        }
                        continue;
                    }
                    let path = path_of(&stack);
                    let mut raw = idx.span(&span)?;
                    if anchor != 0 || tag.is_some() {
                        raw.start = skip_properties(src, raw.start);
                    }
                    if matches!(style, SaphyrStyle::Literal | SaphyrStyle::Folded)
                        && !value.trim().is_empty()
                    {
                        // The parser starts a block scalar's span at its
                        // header (or at its first property); everything
                        // below works from the first content character.
                        raw.start = block_content_start(src, raw.start).ok_or_else(|| {
                            refuse(format!(
                                "redacted file: cannot place block value at {}",
                                format_path(&path)
                            ))
                        })?;
                    }
                    if raw.start > raw.end {
                        return Err(refuse("redacted file: parser reported an inverted span"));
                    }
                    let mut node = scalar_node(src, path, raw, value.to_string(), style)?;
                    if anchor != 0 {
                        anchors.push(AnchorDef {
                            id: anchor,
                            path: node.path.clone(),
                        });
                    }
                    node.anchor = anchor;
                    node.tag = tag.map(|t| format!("{}{}", t.handle, t.suffix));
                    nodes.push(node);
                    value_done(&mut stack);
                }
            }
        }
        if !stack.is_empty() {
            return Err(refuse("redacted file ended inside a collection"));
        }
        Ok(Scanned {
            nodes,
            anchors,
            aliases,
        })
    }
}

/// The top-level keys of a YAML mapping document with the byte offset of the
/// start of the line each sits on, in document order. Tolerates the bare
/// templates [`YamlScanner`] accepts (they parse as flow collections and are
/// skipped as one value).
pub fn top_level_keys(src: &str) -> Result<Vec<(String, usize)>, HlError> {
    let idx = ByteIndex::new(src);
    let parser = Parser::new_from_str(src);
    let mut out = Vec::new();
    let (mut depth, mut expect_key) = (0usize, true);
    for item in parser {
        let (event, span) = item.map_err(|e| parse_error(&e))?;
        match event {
            Event::MappingStart(..) | Event::SequenceStart(..) => {
                depth += 1;
            }
            Event::MappingEnd | Event::SequenceEnd => {
                depth = depth.saturating_sub(1);
                if depth == 1 {
                    expect_key = true;
                }
            }
            Event::Scalar(value, ..) if depth == 1 => {
                if expect_key {
                    let at = idx.byte(span.start.index())?;
                    let line = src[..at].rfind('\n').map_or(0, |n| n + 1);
                    out.push((value.to_string(), line));
                }
                expect_key = !expect_key;
            }
            Event::Alias(_) if depth == 1 => expect_key = !expect_key,
            _ => {}
        }
    }
    Ok(out)
}

/// Given the offset of an alias's `*`, the offset just past its name: the
/// name runs to whitespace, a flow indicator or the end of the text.
fn alias_end(src: &str, start: usize) -> Option<usize> {
    if src.as_bytes().get(start) != Some(&b'*') {
        return None;
    }
    let name = src[start + 1..]
        .find(|c: char| c.is_whitespace() || matches!(c, ',' | '[' | ']' | '{' | '}'))
        .unwrap_or(src.len() - start - 1);
    (name > 0).then_some(start + 1 + name)
}

/// Consume the events of a collection whose start was just read; return the
/// byte offset just past its end.
fn skip_collection<'a>(
    parser: &mut impl Iterator<Item = Result<(Event<'a>, Span), ScanError>>,
    idx: &ByteIndex,
) -> Result<usize, HlError> {
    let mut depth = 1usize;
    loop {
        let Some(item) = parser.next() else {
            return Err(refuse("redacted file ended inside a template"));
        };
        let (event, span) = item.map_err(|e| parse_error(&e))?;
        match event {
            Event::MappingStart(..) | Event::SequenceStart(..) => depth += 1,
            Event::MappingEnd | Event::SequenceEnd => {
                depth -= 1;
                if depth == 0 {
                    return idx.byte(span.end.index());
                }
            }
            Event::StreamEnd | Event::DocumentEnd | Event::DocumentStart(_) => {
                return Err(refuse("redacted file ended inside a template"));
            }
            _ => {}
        }
    }
}

fn scalar_node(
    src: &str,
    path: Vec<PathPart>,
    raw: Range<usize>,
    value: String,
    style: SaphyrStyle,
) -> Result<ScalarNode, HlError> {
    let at = || format_path(&path);
    let (style, span, region) = match style {
        SaphyrStyle::Plain => (ScalarStyle::Plain, raw.clone(), Some(Region::Inline(raw))),
        SaphyrStyle::SingleQuoted | SaphyrStyle::DoubleQuoted => {
            let end = quoted_end(src, raw.start).ok_or_else(|| {
                refuse(format!(
                    "redacted file: cannot place quoted value at {}",
                    at()
                ))
            })?;
            if end > raw.end {
                return Err(refuse(format!(
                    "redacted file: quoted value at {} extends past its parsed span",
                    at()
                )));
            }
            let style = if matches!(style, SaphyrStyle::SingleQuoted) {
                ScalarStyle::SingleQuoted
            } else {
                ScalarStyle::DoubleQuoted
            };
            (style, raw.start..end, Some(Region::Inline(raw.start..end)))
        }
        SaphyrStyle::Literal | SaphyrStyle::Folded => {
            let style = if matches!(style, SaphyrStyle::Literal) {
                ScalarStyle::Literal
            } else {
                ScalarStyle::Folded
            };
            if value.trim().is_empty() {
                // Nothing to hide, and the parser's span for an empty block
                // is not anchored where a non-empty one is.
                (style, raw.clone(), None)
            } else {
                let (header, body, content_end) =
                    block_region(src, raw.clone()).ok_or_else(|| {
                        refuse(format!(
                            "redacted file: cannot place block value at {}",
                            at()
                        ))
                    })?;
                (
                    style,
                    raw.start..content_end,
                    Some(Region::Block { header, body }),
                )
            }
        }
    };
    Ok(ScalarNode {
        path,
        span,
        value,
        kind: NodeKind::Scalar(style),
        region,
        anchor: 0,
        tag: None,
    })
}

/// Where a node's value starts, given the offset where the parser's span for
/// it starts: past its properties (`&anchor`, `!tag`, `!!tag`, `!<uri>`, in
/// any order, with blanks, line breaks and comments between them). `start`
/// itself when the span does not begin with a property. No value begins with
/// `&` or `!`, so this cannot swallow one.
fn skip_properties(src: &str, start: usize) -> usize {
    let b = src.as_bytes();
    let mut i = start;
    let mut seen = false;
    while let Some(&c) = b.get(i) {
        match c {
            b'&' | b'!' => {
                seen = true;
                while i < b.len()
                    && !matches!(b[i], b' ' | b'\t' | b'\r' | b'\n' | b',' | b']' | b'}')
                {
                    i += 1;
                }
            }
            b' ' | b'\t' | b'\r' | b'\n' if seen => i += 1,
            b'#' if seen && matches!(b[i - 1], b' ' | b'\t' | b'\r' | b'\n') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            _ => break,
        }
    }
    if seen { i } else { start }
}

/// For a block scalar whose header indicator (`|` or `>`) is at `header`: the
/// offset of the first content character, which is where the parser starts the
/// span of a block scalar without properties. `None` when no content follows.
fn block_content_start(src: &str, header: usize) -> Option<usize> {
    if !matches!(src.as_bytes().get(header), Some(b'|' | b'>')) {
        return None;
    }
    let mut ls = header + src[header..].find('\n')? + 1;
    loop {
        let line = &src[ls..];
        let indent = line.len() - line.trim_start_matches(' ').len();
        let rest = &line[indent..];
        if rest.is_empty() {
            return None;
        }
        if !rest.starts_with(['\n', '\r']) {
            return Some(ls + indent);
        }
        ls += indent + line[indent..].find('\n')? + 1;
    }
}

/// Given the offset of an opening quote, the offset just past its closing
/// quote.
fn quoted_end(src: &str, start: usize) -> Option<usize> {
    let b = src.as_bytes();
    let q = *b.get(start)?;
    if q != b'\'' && q != b'"' {
        return None;
    }
    let mut i = start + 1;
    while i < b.len() {
        match (q, b[i]) {
            (b'\'', b'\'') => {
                if b.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                return Some(i + 1);
            }
            (b'"', b'\\') => i += 2,
            (b'"', b'"') => return Some(i + 1),
            _ => i += 1,
        }
    }
    None
}

/// Start of the line containing byte `at`.
fn line_start(src: &str, at: usize) -> usize {
    src[..at].rfind('\n').map_or(0, |p| p + 1)
}

/// Offset of the line ending (`\n`, or the `\r` of `\r\n`) ending the line
/// that starts at `ls`, or `src.len()`.
fn line_ending_at(src: &str, ls: usize) -> usize {
    match src[ls..].find('\n') {
        Some(p) => {
            let nl = ls + p;
            if nl > ls && src.as_bytes()[nl - 1] == b'\r' {
                nl - 1
            } else {
                nl
            }
        }
        None => src.len(),
    }
}

/// The block header token in one line: `|` or `>` outside any quotes and
/// before any comment, preceded by a space or line start, followed only by
/// chomping/indentation indicators and then whitespace, a comment, or the
/// end of the line. Returns its range within `line`.
fn header_in_line(line: &str) -> Option<Range<usize>> {
    let b = line.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\'' | b'"' => i = quoted_end(line, i)?,
            b'#' if i == 0 || matches!(b[i - 1], b' ' | b'\t') => return None,
            b'|' | b'>' if i == 0 || matches!(b[i - 1], b' ' | b'\t') => {
                let ind = b[i + 1..]
                    .iter()
                    .take_while(|c| matches!(c, b'+' | b'-' | b'0'..=b'9'))
                    .count();
                let rest = line[i + 1 + ind..].trim_start_matches([' ', '\t']);
                if rest.is_empty() || rest.starts_with('#') {
                    return Some(i..i + 1 + ind);
                }
                i += 1;
            }
            _ => i += 1,
        }
    }
    None
}

/// For a block scalar whose parsed span is `raw`: the header token, the body
/// to delete, and the end of the content.
fn block_region(src: &str, raw: Range<usize>) -> Option<(Range<usize>, Range<usize>, usize)> {
    let content_line = line_start(src, raw.start);
    let content_indent = raw.start - content_line;
    if !src[content_line..raw.start].bytes().all(|c| c == b' ') {
        return None;
    }

    // Header: the nearest non-blank line above the first content line.
    let mut ls = content_line;
    let header_line = loop {
        if ls == 0 {
            return None;
        }
        let prev_end = ls - 1;
        ls = line_start(src, prev_end);
        if !src[ls..prev_end].trim().is_empty() {
            break ls;
        }
    };
    let header_eol = line_ending_at(src, header_line);
    let token = header_in_line(&src[header_line..header_eol])?;
    let explicit_indent = src[header_line + token.start..header_line + token.end]
        .bytes()
        .any(|c| c.is_ascii_digit());
    let header = header_line + token.start..header_line + token.end;

    // Content end: the end of the last line that is neither blank nor (when
    // the content indentation is known) a comment indented less than the
    // content. The parsed span runs on over such lines and over the next
    // token's indentation.
    let mut lines: Vec<(usize, &str)> = Vec::new();
    let mut pos = content_line;
    for seg in src[content_line..raw.end].split_inclusive('\n') {
        lines.push((pos, crate::line::strip_line_ending(seg)));
        pos += seg.len();
    }
    let last = lines.iter().rposition(|&(start, line)| {
        let unindented = line.trim_start_matches(' ');
        let indent = line.len() - unindented.len();
        let blank = unindented.trim_matches([' ', '\t']).is_empty();
        let outdented_comment = !explicit_indent
            && start > content_line
            && unindented.starts_with('#')
            && indent < content_indent;
        !blank && !outdented_comment
    })?;
    let end = lines[last].0 + lines[last].1.len();
    if header_eol > end {
        return None;
    }
    Some((header, header_eol..end, end))
}
