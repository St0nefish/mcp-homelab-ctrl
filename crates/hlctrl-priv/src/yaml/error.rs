//! Why a YAML text could not be read, or a value not written.

use std::fmt;

/// A failure of the YAML layer.
///
/// Every message is one line and names a position when the library knows
/// one. No message quotes a scalar of the document except where noted on the
/// variant (a refused tag's name, an ambiguous number's spelling): a parse
/// error says what was expected and where, never the text it found there.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The text is not YAML, or not the shape the target type wants.
    #[error(transparent)]
    Parse(ParseError),
    /// A node carries a tag the reader was not told to accept (see
    /// [`super::scan::Rules::tags`]). `tag` is the tag as written (`!foo`).
    #[error("unsupported YAML tag `{tag}` at line {line}, column {column}")]
    Tag { tag: String, line: u64, column: u64 },
    /// A plain integer with a leading zero (`0644`), which YAML 1.1 reads as
    /// octal and YAML 1.2 as decimal (see [`super::scan::Rules::leading_zero_ints`]).
    /// `text` is the scalar as written.
    #[error(
        "ambiguous number `{text}` at line {line}, column {column}: quote it, or drop the leading zero"
    )]
    AmbiguousNumber {
        text: String,
        line: u64,
        column: u64,
    },
    /// A plain integer outside the 64-bit range, which a [`super::Value`]
    /// cannot hold (it is not silently read as a float).
    #[error("integer out of range at line {line}, column {column}")]
    IntOutOfRange { line: u64, column: u64 },
    /// A merge key `<<` whose value is a scalar (null included), or a list
    /// holding a scalar or a nested list, in a profile that applies merges (see
    /// [`super::scan::Rules::strict_merge`]).
    #[error(
        "bad merge at line {line}, column {column}: merging needs a mapping or a list of mappings"
    )]
    BadMerge { line: u64, column: u64 },
    /// A raw NEL (U+0085), U+2028 or U+2029 in a document read (see
    /// [`super::scan::Rules::line_separators`]). `code_point` is the
    /// character's scalar value; the text around it is never quoted.
    #[error(
        "raw U+{code_point:04X} at line {line}, column {column}: compose reads it as a line break; write it as an escape in a double-quoted string"
    )]
    LineSeparator {
        code_point: u32,
        line: u64,
        column: u64,
    },
    /// The document has no content (empty, whitespace, comments, or a bare
    /// `---`) and the target needs one.
    #[error("empty YAML document")]
    Empty,
    /// The bytes are not UTF-8.
    #[error("YAML text is not valid UTF-8")]
    Encoding(#[source] std::str::Utf8Error),
    /// A [`super::Value`] does not have the shape the target type wants
    /// ([`super::from_value`]). Serde's own message, which may name the
    /// value it found.
    #[error("{0}")]
    Data(String),
    /// A value could not be written as YAML.
    #[error(transparent)]
    Emit(EmitError),
}

impl Error {
    /// The 1-indexed line the failure was found at, when known.
    pub fn line(&self) -> Option<u64> {
        match self {
            Error::Parse(e) => e.0.location().map(|l| l.line()),
            Error::Tag { line, .. }
            | Error::AmbiguousNumber { line, .. }
            | Error::IntOutOfRange { line, .. }
            | Error::BadMerge { line, .. }
            | Error::LineSeparator { line, .. } => Some(*line),
            Error::Empty | Error::Encoding(_) | Error::Data(_) | Error::Emit(_) => None,
        }
    }

    /// The 1-indexed column (in characters) the failure was found at, when
    /// known.
    pub fn column(&self) -> Option<u64> {
        match self {
            Error::Parse(e) => e.0.location().map(|l| l.column()),
            Error::Tag { column, .. }
            | Error::AmbiguousNumber { column, .. }
            | Error::IntOutOfRange { column, .. }
            | Error::BadMerge { column, .. }
            | Error::LineSeparator { column, .. } => Some(*column),
            Error::Empty | Error::Encoding(_) | Error::Data(_) | Error::Emit(_) => None,
        }
    }

    pub(crate) fn parse(e: serde_saphyr::Error) -> Self {
        Error::Parse(ParseError(e))
    }

    pub(crate) fn emit(e: serde_saphyr::SerializeError) -> Self {
        Error::Emit(EmitError(e))
    }
}

impl serde::de::Error for Error {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Error::Data(msg.to_string())
    }
}

/// The YAML library's parse or type error, kept whole for its message and
/// position but opaque: the library is not part of this crate's API.
pub struct ParseError(serde_saphyr::Error);

impl fmt::Display for ParseError {
    /// The library's user-facing wording (no hints about its own options),
    /// never a source snippet: one line, `... at line L, column C`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let options = serde_saphyr::render_options! {
            formatter: &serde_saphyr::UserMessageFormatter,
            snippets: serde_saphyr::SnippetMode::Off,
        };
        self.0.render_to(f, options)
    }
}

impl fmt::Debug for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ParseError({self})")
    }
}

impl std::error::Error for ParseError {}

/// The YAML library's serialization error, opaque like [`ParseError`].
pub struct EmitError(serde_saphyr::SerializeError);

impl fmt::Display for EmitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.0, f)
    }
}

impl fmt::Debug for EmitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EmitError({self})")
    }
}

impl std::error::Error for EmitError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_send_sync<T: Send + Sync + 'static>() {}

    #[test]
    fn errors_cross_threads() {
        assert_send_sync::<Error>();
        assert_send_sync::<ParseError>();
        assert_send_sync::<EmitError>();
    }

    #[test]
    fn positions_of_the_scan_errors() {
        let e = Error::Tag {
            tag: "!foo".into(),
            line: 2,
            column: 5,
        };
        assert_eq!((e.line(), e.column()), (Some(2), Some(5)));
        assert_eq!(
            e.to_string(),
            "unsupported YAML tag `!foo` at line 2, column 5"
        );
        assert_eq!(Error::Empty.line(), None);
    }
}
