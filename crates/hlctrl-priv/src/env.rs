//! The env-file parser and splicer: one definition, shared by the controller
//! (`hlctrl_core::files::secrets`) and the node helper's `secret.env_keys` /
//! `secret.env_set` (§8.1).
//!
//! A **pure** module: `&str` in, positions or a new `String` out. Values are
//! never copied into an error, a log line or a key listing; every error here
//! carries line numbers and key names only.
//!
//! # What the parser recognises
//!
//! It mirrors how compose reads an `env_file` closely enough to find
//! assignments: a line `[export ]KEY=` or `KEY:` (leading whitespace allowed,
//! whitespace before the separator allowed) assigns `KEY`; a value that opens a
//! quote it does not close on its own line continues until a line that does,
//! and those continuation lines assign nothing. Everything else — comments,
//! blank lines, text that is not an assignment — is skipped.
//!
//! # The line rule
//!
//! Lines are split by `split_inclusive('\n')` and [`strip_line_ending`], the
//! same rule as `str::lines()`, because a replacement needs each line's byte
//! offsets. Nothing is trimmed: a key is recognised by its pattern, never cut
//! out of a trimmed line, and the bytes around it stay the file's own. A
//! value's trailing whitespace is data; `a\r\r\n` is the value `a\r` and one
//! CRLF. An appended assignment uses `\r\n` when the file already does.

use std::fmt;
use std::ops::Range;

use serde::{Deserialize, Serialize};

use crate::line::strip_line_ending;

/// Suffix of a secret name that is an env file.
pub const ENV_FILE_SUFFIX: &str = ".env";

/// Whether secret `name` is an env file.
pub fn is_env_file_name(name: &str) -> bool {
    name.ends_with(ENV_FILE_SUFFIX)
}

// ---------------------------------------------------------------------------
// EnvKey
// ---------------------------------------------------------------------------

/// A key to set in an env file: `[A-Za-z_][A-Za-z0-9_]*`.
///
/// Narrower than what the parser recognises when listing (which also accepts
/// `.` and `-` after the first character, as compose does): a key this tool
/// writes is one every consumer of the file can read as a variable name.
///
/// In JSON it is a string, validated on decode.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(test, derive(schemars::JsonSchema))]
#[serde(try_from = "String", into = "String")]
pub struct EnvKey(String);

/// Why a key was refused. Carries the offending key, which is a name the
/// caller chose, never a value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid env key {value:?}: must match [A-Za-z_][A-Za-z0-9_]*")]
pub struct EnvKeyError {
    pub value: String,
}

impl EnvKey {
    /// Parse a caller-supplied key.
    ///
    /// # Errors
    ///
    /// [`EnvKeyError`] for an empty key or one outside
    /// `[A-Za-z_][A-Za-z0-9_]*` (wildcards, whitespace, `=` included).
    pub fn parse(s: &str) -> Result<Self, EnvKeyError> {
        let mut chars = s.chars();
        let valid = chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_');
        if valid {
            Ok(Self(s.to_string()))
        } else {
            Err(EnvKeyError {
                value: s.to_string(),
            })
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for EnvKey {
    type Error = EnvKeyError;
    fn try_from(s: String) -> Result<Self, EnvKeyError> {
        Self::parse(&s)
    }
}

impl From<EnvKey> for String {
    fn from(k: EnvKey) -> String {
        k.0
    }
}

impl fmt::Display for EnvKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

// ---------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------

/// One assignment found in an env file. Positions only — never the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvAssignment {
    pub key: String,
    /// 1-based line number of the assignment.
    pub line_no: usize,
    /// Byte offset just past the `=` separator.
    pub value_start: usize,
    /// Byte offset of the end of the assignment's line, before its line
    /// ending.
    pub line_end: usize,
    /// The value opens a quote that its own line does not close.
    pub multi_line: bool,
}

/// Why an env file could not be parsed. Carries line numbers and key names,
/// never content.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EnvParseError {
    #[error("the value of {key} opened on line {line} has no closing quote")]
    UnterminatedQuote { key: String, line: usize },
    /// A line that is not blank, not a comment and not `[export ]KEY=value`:
    /// the file is not an env file, and nothing is concluded from it.
    #[error("line {line} is not a `KEY=value` assignment, a comment or blank")]
    NotAnAssignment { line: usize },
}

/// Every assignment in `content`, in file order.
///
/// The grammar is strict: outside a multi-line quoted value, every line is
/// blank, a `#` comment, or `[export ]KEY=value`. Anything else is an error,
/// so a key list is never built from a file that is not an env file.
///
/// # Errors
///
/// [`EnvParseError`] for a quoted value that never closes, or a line that is
/// none of the three forms.
pub fn parse_env_assignments(content: &str) -> Result<Vec<EnvAssignment>, EnvParseError> {
    let mut out: Vec<EnvAssignment> = Vec::new();
    // The quote a multi-line value is open in, and the index of the
    // assignment that opened it.
    let mut open: Option<(char, usize)> = None;
    let mut offset = 0;

    for (idx, raw) in content.split_inclusive('\n').enumerate() {
        let start = offset;
        offset += raw.len();
        let line = strip_line_ending(raw);

        if let Some((quote, _)) = open {
            if closes(quote, line) {
                open = None;
            }
            continue;
        }

        let Some((key, sep_end)) = match_assignment(line) else {
            let body = line.trim_start_matches(|c: char| c.is_ascii_whitespace());
            if body.is_empty() || body.starts_with('#') {
                continue;
            }
            return Err(EnvParseError::NotAnAssignment { line: idx + 1 });
        };
        let rest = line[sep_end..].trim_start_matches(|c: char| c.is_ascii_whitespace());
        let opened = rest
            .chars()
            .next()
            .filter(|q| matches!(q, '\'' | '"'))
            .filter(|q| !closes(*q, &rest[1..]));
        out.push(EnvAssignment {
            key: key.to_string(),
            line_no: idx + 1,
            value_start: start + sep_end,
            line_end: start + line.len(),
            multi_line: opened.is_some(),
        });
        if let Some(q) = opened {
            open = Some((q, out.len() - 1));
        }
    }

    match open {
        Some((_, i)) => Err(EnvParseError::UnterminatedQuote {
            key: out[i].key.clone(),
            line: out[i].line_no,
        }),
        None => Ok(out),
    }
}

/// Match `^\s*(export\s+)?KEY\s*=` at the start of `line`, `KEY` being
/// `[A-Za-z_][A-Za-z0-9_.-]*`. Returns the key and the byte offset just past
/// the `=`. `KEY: value` is not an assignment: the env grammar has no `:`
/// separator.
fn match_assignment(line: &str) -> Option<(&str, usize)> {
    let ws = |c: char| c.is_ascii_whitespace();
    let lead = line.len() - line.trim_start_matches(ws).len();

    // `export KEY=` first; `export=` assigns a key named `export`, which the
    // second attempt finds.
    if let Some(after) = line[lead..].strip_prefix("export") {
        let gap = after.len() - after.trim_start_matches(ws).len();
        if gap > 0
            && let Some(m) = match_key_and_separator(line, lead + "export".len() + gap)
        {
            return Some(m);
        }
    }
    match_key_and_separator(line, lead)
}

/// Match `KEY\s*=` at byte offset `at` of `line`.
fn match_key_and_separator(line: &str, at: usize) -> Option<(&str, usize)> {
    let tail = &line[at..];
    let mut chars = tail.char_indices();
    let (_, first) = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    let key_len = chars
        .find(|(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')))
        .map_or(tail.len(), |(i, _)| i);
    let after_key = &tail[key_len..];
    let after_ws = after_key.trim_start_matches(|c: char| c.is_ascii_whitespace());
    if after_ws.chars().next()? != '=' {
        return None;
    }
    let sep_end = at + key_len + (after_key.len() - after_ws.len()) + 1;
    Some((&tail[..key_len], sep_end))
}

/// Whether `text` contains the closing `quote`. Inside double quotes an
/// escaped backslash or escaped `"` does not close.
fn closes(quote: char, text: &str) -> bool {
    if quote == '"' {
        text.replace("\\\\", "").replace("\\\"", "").contains('"')
    } else {
        text.contains(quote)
    }
}

/// The key names `content` assigns, in file order.
///
/// # Errors
///
/// [`EnvParseError`] for a quoted value that never closes: where its
/// continuation ends is unknowable, so so is every key after it.
pub fn env_keys(content: &str) -> Result<Vec<String>, EnvParseError> {
    Ok(parse_env_assignments(content)?
        .into_iter()
        .map(|a| a.key)
        .collect())
}

/// Each assignment's value as a dotenv reader (compose's among them) takes
/// it, in file order: what compose interpolates when the file is its
/// `--env-file`, an `include` `env_file`, or a service's `env_file`. For the
/// helper's secret scrub only; the values never leave it.
///
/// - single quotes: the text between them, literally;
/// - double quotes: the text between them, with `\n`, `\r`, `\t`, `\\` and
///   `\"` unescaped (any other `\x` kept as written);
/// - unquoted: the text up to a ` #` comment, without surrounding whitespace
///   (the value's whitespace is not its own in a dotenv line).
///
/// `${VAR}` references inside a value are not expanded: an expanded value is
/// built from other values the scrub holds anyway. Empty values are left
/// out. A file that does not parse yields none.
pub fn assignment_values(content: &str) -> Vec<String> {
    let Ok(assignments) = parse_env_assignments(content) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for a in assignments {
        let raw = content[a.value_start..]
            .trim_start_matches([' ', '\t'])
            .to_string();
        let value = match raw.chars().next() {
            Some('\'') => raw[1..].split('\'').next().unwrap_or("").to_string(),
            Some('"') => unescape_double(&raw[1..]),
            _ => {
                let line = &content[a.value_start..a.line_end];
                let body = match line.find(" #").or_else(|| line.find("\t#")) {
                    Some(i) => &line[..i],
                    None => line,
                };
                body.trim_matches(|c: char| c.is_ascii_whitespace())
                    .to_string()
            }
        };
        if !value.is_empty() {
            out.push(value);
        }
    }
    out
}

/// The body of a double-quoted value, up to its unescaped closing quote.
fn unescape_double(rest: &str) -> String {
    let mut out = String::new();
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '"' => break,
            '\\' => match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            },
            c => out.push(c),
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Editing
// ---------------------------------------------------------------------------

/// Where a key's new assignment goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnvSlot {
    /// Replace the value of the one existing assignment: the bytes in this
    /// range (from just past the separator to the end of its line).
    Replace(Range<usize>),
    /// Append a new assignment at the end of the file.
    Append,
}

/// Why a key cannot be set in an env file. Refusals, never guesses; each
/// names keys and line numbers only.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EnvEditError {
    #[error(transparent)]
    Parse(#[from] EnvParseError),
    /// The file assigns a key more than once — the target included; which one
    /// compose uses is not this tool's call.
    #[error("the file assigns {} more than once", keys.join(", "))]
    Repeated { keys: Vec<String> },
    #[error("its value on line {line} spans several lines")]
    MultiLine { key: String, line: usize },
    #[error("the value for {key} is empty")]
    EmptyValue { key: String },
    #[error(
        "the value for {key} contains a single quote, backslash, NUL, CR or LF, which a \
         single-quoted env value cannot hold"
    )]
    UnquotableValue { key: String },
    #[error(
        "the value for {key} starts or ends with whitespace, or contains NUL, CR or LF, which a \
         line of an env file cannot hold: make it a secret file of its own"
    )]
    UnliteralValue { key: String },
    /// A value [`env_value`] does not read: its meaning would depend on how
    /// a consumer treats quotes, escapes, `$` or a trailing comment.
    #[error(
        "the value of {key} on line {line} is not in a form that is copied verbatim: \
         single-quoted, double-quoted without \\ $ or \" inside, or bare without whitespace, \
         #, quotes, \\ or $"
    )]
    UncopyableValue { key: String, line: usize },
}

/// Find where `key` is set in env file `content`.
///
/// # Errors
///
/// [`EnvEditError`], refusing rather than guessing, when the file does not
/// parse under the env grammar (a line that is not an assignment, such as
/// `KEY: value`, or a quoted value that never closes), assigns any key more
/// than once, or sets `key` with a value spanning several lines.
pub fn locate_env_key(content: &str, key: &EnvKey) -> Result<EnvSlot, EnvEditError> {
    let assignments = parse_env_assignments(content)?;

    let mut seen = std::collections::BTreeMap::<&str, usize>::new();
    for a in &assignments {
        *seen.entry(&a.key).or_default() += 1;
    }
    let repeated: Vec<String> = seen
        .iter()
        .filter(|(_, n)| **n > 1)
        .map(|(k, _)| (*k).to_string())
        .collect();
    if !repeated.is_empty() {
        return Err(EnvEditError::Repeated { keys: repeated });
    }

    let Some(target) = assignments.iter().find(|a| a.key == key.as_str()) else {
        return Ok(EnvSlot::Append);
    };
    if target.multi_line {
        return Err(EnvEditError::MultiLine {
            key: key.to_string(),
            line: target.line_no,
        });
    }
    Ok(EnvSlot::Replace(target.value_start..target.line_end))
}

/// The value `key` is set to in env file `content`, or `None` when the file
/// does not assign it (`secret.copy` reads a source key this way).
///
/// Only a value whose meaning is unambiguous is read, so the copy is the
/// value every consumer sees: `'v'` (no `'` inside), `"v"` (no `\`, `$` or
/// `"` inside) or a bare `v` (no whitespace, `#`, quote, `\` or `$`), filling
/// the rest of its line exactly from just past the `=`: whitespace after the
/// `=` is refused, never trimmed. A value's bytes are never trimmed. The
/// value is borrowed from `content`; nothing here copies it.
///
/// # Errors
///
/// As [`locate_env_key`] (the file does not parse, a key is repeated, the
/// value spans lines); [`EnvEditError::EmptyValue`] for an empty value;
/// [`EnvEditError::UncopyableValue`] for any other form.
pub fn env_value<'a>(content: &'a str, key: &EnvKey) -> Result<Option<&'a str>, EnvEditError> {
    let EnvSlot::Replace(range) = locate_env_key(content, key)? else {
        return Ok(None);
    };
    let raw = &content[range.clone()];
    let uncopyable = || EnvEditError::UncopyableValue {
        key: key.to_string(),
        line: content[..range.start].matches('\n').count() + 1,
    };
    if raw.is_empty() {
        return Err(EnvEditError::EmptyValue {
            key: key.to_string(),
        });
    }
    let quoted = |q: char, forbidden: &[char]| -> Option<&'a str> {
        let inner = raw.strip_prefix(q)?.strip_suffix(q)?;
        (!inner.contains(forbidden)).then_some(inner)
    };
    let value = match raw.chars().next() {
        Some('\'') => quoted('\'', &['\'']),
        Some('"') => quoted('"', &['"', '\\', '$']),
        _ => (!raw.contains(not_bare)).then_some(raw),
    };
    match value {
        Some("") => Err(EnvEditError::EmptyValue {
            key: key.to_string(),
        }),
        Some(v) => Ok(Some(v)),
        None => Err(uncopyable()),
    }
}

/// A byte a bare env value cannot hold as it is: whitespace, `#`, a quote,
/// `\` or `$` (each read differently by some consumer).
fn not_bare(c: char) -> bool {
    c.is_ascii_whitespace() || matches!(c, '#' | '\'' | '"' | '\\' | '$')
}

/// Refuse a value that cannot be written as a single-quoted env value.
///
/// Single quotes make every other byte literal (`$` included), so the only
/// values refused are those single quotes cannot hold on one line, and an
/// empty one. The error never carries the value.
///
/// # Errors
///
/// [`EnvEditError::EmptyValue`] or [`EnvEditError::UnquotableValue`] (`'`,
/// `\`, NUL, CR or LF).
pub fn check_env_value(key: &EnvKey, value: &str) -> Result<(), EnvEditError> {
    if value.is_empty() {
        return Err(EnvEditError::EmptyValue {
            key: key.to_string(),
        });
    }
    if value.contains(['\'', '\\', '\0', '\r', '\n']) {
        return Err(EnvEditError::UnquotableValue {
            key: key.to_string(),
        });
    }
    Ok(())
}

/// `content` with `key` set to `value` at `slot`, written `'value'`. Every
/// byte outside the slot is unchanged. An appended assignment starts on a new
/// line (one is added when the file does not end with one) and ends with a
/// line ending, `\r\n` when the file already uses them and `\n` otherwise.
///
/// The caller is responsible for the returned `String`'s lifetime: it holds a
/// secret, and the controller wraps it in `Zeroizing`.
pub fn splice_env_value(content: &str, slot: &EnvSlot, key: &EnvKey, value: &str) -> String {
    splice(content, slot, key, value.len() + 2, |out| {
        out.push('\'');
        out.push_str(value);
        out.push('\'');
    })
}

/// `content` with `key` set to `value` at `slot`, written bare (`KEY=value`),
/// as [`splice_env_value`] places it; `None` for a value a bare assignment
/// does not hold as it is (empty, or holding whitespace, `#`, a quote, `\` or
/// `$`): [`splice_env_value`] quotes those. For a value that is not a secret,
/// such as a path, written the way a person would.
pub fn splice_env_plain(
    content: &str,
    slot: &EnvSlot,
    key: &EnvKey,
    value: &str,
) -> Option<String> {
    if value.is_empty() || value.contains(not_bare) {
        return None;
    }
    Some(splice(content, slot, key, value.len(), |out| {
        out.push_str(value);
    }))
}

/// `content` with the value `write` writes (`len` bytes) at `slot`.
fn splice(
    content: &str,
    slot: &EnvSlot,
    key: &EnvKey,
    len: usize,
    write: impl Fn(&mut String),
) -> String {
    let mut out = String::with_capacity(content.len() + key.as_str().len() + len + 4);
    match slot {
        EnvSlot::Replace(range) => {
            out.push_str(&content[..range.start]);
            write(&mut out);
            out.push_str(&content[range.end..]);
        }
        EnvSlot::Append => {
            let eol = if content.contains("\r\n") {
                "\r\n"
            } else {
                "\n"
            };
            out.push_str(content);
            if !content.is_empty() && !content.ends_with('\n') {
                out.push_str(eol);
            }
            out.push_str(key.as_str());
            out.push('=');
            write(&mut out);
            out.push_str(eol);
        }
    }
    out
}

/// One assignment's key and the length of its value, as `secret.list`
/// reports it. Never the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvValueLen {
    pub key: String,
    /// The value's length in bytes as written: everything after the `=` to
    /// the end of its line, less one pair of enclosing matching quotes.
    /// Nothing is trimmed and no escape is interpreted. `None` for a value
    /// that spans several lines.
    pub value_len: Option<u64>,
}

/// Every assignment of `content`, in file order, with its value's length
/// ([`EnvValueLen`]). A repeated key is listed once per assignment, as
/// [`env_keys`] lists it.
///
/// # Errors
///
/// [`EnvParseError`], as [`parse_env_assignments`].
pub fn env_value_lens(content: &str) -> Result<Vec<EnvValueLen>, EnvParseError> {
    Ok(parse_env_assignments(content)?
        .into_iter()
        .map(|a| {
            let value_len = (!a.multi_line).then(|| {
                let raw = &content.as_bytes()[a.value_start..a.line_end];
                let inner = match raw {
                    [q @ (b'\'' | b'"'), inner @ .., end] if q == end => inner,
                    _ => raw,
                };
                inner.len() as u64
            });
            EnvValueLen {
                key: a.key,
                value_len,
            }
        })
        .collect())
}

/// `content` without `key`'s assignment: its whole line, line ending
/// included, and nothing else. `None` when the file does not assign `key`.
///
/// # Errors
///
/// As [`locate_env_key`]: the file does not parse, assigns some key more than
/// once, or sets `key` with a value spanning several lines. Each is a refusal
/// rather than a guess at which line to drop.
pub fn remove_env_key(content: &str, key: &EnvKey) -> Result<Option<String>, EnvEditError> {
    Ok(remove_at(content, locate_env_key(content, key)?))
}

/// `content` without the line of `slot`.
fn remove_at(content: &str, slot: EnvSlot) -> Option<String> {
    let EnvSlot::Replace(range) = slot else {
        return None;
    };
    let start = content[..range.start].rfind('\n').map_or(0, |i| i + 1);
    let rest = &content[range.end..];
    let eol = if rest.starts_with("\r\n") {
        2
    } else {
        usize::from(rest.starts_with('\n'))
    };
    let mut out = String::with_capacity(content.len());
    out.push_str(&content[..start]);
    out.push_str(&content[range.end + eol..]);
    Some(out)
}

// ---------------------------------------------------------------------------
// kustomize's form
// ---------------------------------------------------------------------------

/// How the reader of an env file takes its values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvForm {
    /// compose: quotes, escapes, `$` and comments mean something, so a value
    /// is written in single quotes.
    Dotenv,
    /// A kustomize generator: what follows the first `=` is the value as it
    /// is, quotes included, so a value is written bare.
    Literal,
}

impl EnvForm {
    /// Refuse a value this form does not hold, before a file is looked at.
    ///
    /// # Errors
    ///
    /// As [`check_env_value`]; [`EnvEditError::UnliteralValue`].
    pub fn check(self, key: &EnvKey, value: &str) -> Result<(), EnvEditError> {
        if self == EnvForm::Dotenv || value.is_empty() {
            return check_env_value(key, value);
        }
        if value.contains(['\0', '\r', '\n']) || value.trim() != value {
            return Err(EnvEditError::UnliteralValue {
                key: key.to_string(),
            });
        }
        Ok(())
    }

    /// `content` with `key` set to `value`, and whether it was set before.
    ///
    /// # Errors
    ///
    /// As [`locate_env_key`].
    pub fn set(
        self,
        content: &str,
        key: &EnvKey,
        value: &str,
    ) -> Result<(String, bool), EnvEditError> {
        let slot = self.locate(content, key)?;
        let replaced = matches!(slot, EnvSlot::Replace(_));
        let out = match self {
            EnvForm::Dotenv => splice_env_value(content, &slot, key, value),
            EnvForm::Literal => splice(content, &slot, key, value.len(), |out| {
                out.push_str(value);
            }),
        };
        Ok((out, replaced))
    }

    /// The value of `key`, verbatim.
    ///
    /// # Errors
    ///
    /// As [`env_value`].
    pub fn get<'a>(self, content: &'a str, key: &EnvKey) -> Result<Option<&'a str>, EnvEditError> {
        match self {
            EnvForm::Dotenv => env_value(content, key),
            EnvForm::Literal => Ok(match self.locate(content, key)? {
                EnvSlot::Replace(range) => content.get(range),
                EnvSlot::Append => None,
            }),
        }
    }

    /// `content` without `key`'s line; `None` when it has none.
    ///
    /// # Errors
    ///
    /// As [`remove_env_key`].
    pub fn remove(self, content: &str, key: &EnvKey) -> Result<Option<String>, EnvEditError> {
        Ok(remove_at(content, self.locate(content, key)?))
    }

    fn locate(self, content: &str, key: &EnvKey) -> Result<EnvSlot, EnvEditError> {
        if self == EnvForm::Dotenv {
            return locate_env_key(content, key);
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut repeated = Vec::new();
        let mut slot = EnvSlot::Append;
        let mut at = 0;
        for raw in content.split_inclusive('\n') {
            let start = at;
            at += raw.len();
            let line = crate::line::strip_line_ending(raw);
            let body = line.trim_start();
            if body.is_empty() || body.starts_with('#') {
                continue;
            }
            let Some((name, value)) = body.split_once('=') else {
                continue;
            };
            if !seen.insert(name) {
                repeated.push(name.to_string());
            }
            if name == key.as_str() {
                let end = start + line.len();
                slot = EnvSlot::Replace(end - value.len()..end);
            }
        }
        if repeated.is_empty() {
            Ok(slot)
        } else {
            Err(EnvEditError::Repeated { keys: repeated })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_literal_form_is_what_kustomize_reads() {
        let l = EnvForm::Literal;
        let text = "# K=no\nA='q'\n  B=x=y #z\n";
        assert_eq!(l.get(text, &key("A")).unwrap(), Some("'q'"));
        assert_eq!(l.get(text, &key("B")).unwrap(), Some("x=y #z"));
        assert_eq!(l.get(text, &key("K")).unwrap(), None);
        let (set, replaced) = l.set(text, &key("A"), "a'b\"c\\d$e #f").unwrap();
        assert!(replaced);
        assert_eq!(set, "# K=no\nA=a'b\"c\\d$e #f\n  B=x=y #z\n");
        assert_eq!(l.get(&set, &key("A")).unwrap(), Some("a'b\"c\\d$e #f"));
        assert_eq!(l.set("A=1", &key("K"), "v").unwrap().0, "A=1\nK=v\n");
        let gone = l.remove(text, &key("A")).unwrap().unwrap();
        assert_eq!(gone, "# K=no\n  B=x=y #z\n");
        assert_eq!(l.remove(text, &key("K")).unwrap(), None);
        assert!(l.get("A=1\nA=2\n", &key("K")).is_err());
        for bad in ["", "a\nb", " a", "a\t", "a\0"] {
            assert!(l.check(&key("A"), bad).is_err(), "{bad:?}");
        }
        l.check(&key("A"), "it's #1 $x").unwrap();
    }

    fn key(s: &str) -> EnvKey {
        EnvKey::parse(s).expect("valid key")
    }

    fn set(content: &str, k: &str, value: &str) -> Result<String, EnvEditError> {
        let k = key(k);
        let slot = locate_env_key(content, &k)?;
        check_env_value(&k, value)?;
        Ok(splice_env_value(content, &slot, &k, value))
    }

    #[test]
    fn env_key_grammar() {
        for k in ["A", "_", "DB_PASSWORD", "_x9", "a1_B2"] {
            assert_eq!(EnvKey::parse(k).expect(k).as_str(), k);
        }
        for k in [
            "", "9A", "A-B", "A.B", "A B", " A", "A ", "A=", "A*", "A?", "[A]", "A\n", "Ä", "-A",
            "$A",
        ] {
            assert!(EnvKey::parse(k).is_err(), "{k:?} must be refused");
        }
    }

    /// A plain splice writes the value bare where the quoted one would
    /// quote it, and declines a value a bare assignment does not hold.
    #[test]
    fn a_plain_splice_writes_bare_or_declines() {
        let k = EnvKey::parse("P").unwrap();
        let file = "export P=/old # c\r\nQ=1\r\n";
        let slot = locate_env_key(file, &k).unwrap();
        assert_eq!(
            splice_env_plain(file, &slot, &k, "/new").as_deref(),
            Some("export P=/new\r\nQ=1\r\n")
        );
        assert_eq!(
            splice_env_value(file, &slot, &k, "/new"),
            "export P='/new'\r\nQ=1\r\n"
        );
        assert_eq!(
            splice_env_plain("Q=1", &EnvSlot::Append, &k, "/new").as_deref(),
            Some("Q=1\nP=/new\n")
        );
        for v in ["", "a b", "a#b", "$x", "a'b", "a\\b"] {
            assert_eq!(splice_env_plain(file, &slot, &k, v), None, "{v:?}");
        }
    }

    #[test]
    fn env_key_serde_validates() {
        let k: EnvKey = serde_json::from_str("\"DB_PASSWORD\"").unwrap();
        assert_eq!(k.as_str(), "DB_PASSWORD");
        assert!(serde_json::from_str::<EnvKey>("\"A-B\"").is_err());
        assert!(serde_json::from_str::<EnvKey>("\"\"").is_err());
    }

    #[test]
    fn keys_skip_comments_and_blanks_and_honour_export() {
        let env = "\
# a comment
   # an indented comment

export API_TOKEN=abc
  INDENTED=1
SPACED = x
DOTTED.KEY-1=z
export=literal-key-named-export
";
        assert_eq!(
            env_keys(env).unwrap(),
            ["API_TOKEN", "INDENTED", "SPACED", "DOTTED.KEY-1", "export"]
        );
    }

    #[test]
    fn quoted_values_on_one_line_do_not_swallow_later_keys() {
        let env = "A='x # not a comment'\nB=\"y \\\" z\"\nC='it''s'\nD=\"a\\\\\"\nE=e\n";
        assert_eq!(env_keys(env).unwrap(), ["A", "B", "C", "D", "E"]);
    }

    #[test]
    fn multi_line_quoted_values_are_one_key() {
        let env = "\
PEM='-----BEGIN KEY-----
NOT_A_KEY=inside the value
-----END KEY-----'
JSON=\"{
  \\\"k\\\": \\\"v\\\",
  FAKE=1
}\"
AFTER=1
";
        assert_eq!(env_keys(env).unwrap(), ["PEM", "JSON", "AFTER"]);
    }

    #[test]
    fn an_unterminated_quote_is_an_error_naming_the_key_not_the_value() {
        let err = env_keys("A=1\nB='CANARY\nC=3\n").unwrap_err();
        assert_eq!(
            err,
            EnvParseError::UnterminatedQuote {
                key: "B".into(),
                line: 2
            }
        );
        assert!(!err.to_string().contains("CANARY"), "{err}");
    }

    /// `a\r\r\n` is the value `a\r` and one CRLF: exactly one line ending is
    /// stripped, so the second key is still found and the stray `\r` stays
    /// in the first line.
    #[test]
    fn crlf_and_stray_carriage_returns_are_data_not_line_endings() {
        let env = "A=a\r\r\nB='b'\r\n";
        assert_eq!(env_keys(env).unwrap(), ["A", "B"]);
        let a = &parse_env_assignments(env).unwrap()[0];
        assert_eq!(&env[a.value_start..a.line_end], "a\r");
    }

    /// A lone CR is not a line ending: `A=1\rB=2` is one line and one key.
    #[test]
    fn a_lone_cr_does_not_split_a_line() {
        assert_eq!(env_keys("A=1\rB=2\n").unwrap(), ["A"]);
        assert_eq!(set("A=1\rB=2\n", "A", "v").unwrap(), "A='v'\n");
    }

    #[test]
    fn duplicate_keys_are_listed_once_per_assignment() {
        assert_eq!(env_keys("A=1\nB=2\nA=3\n").unwrap(), ["A", "B", "A"]);
    }

    #[test]
    fn an_empty_file_has_no_keys() {
        assert!(env_keys("").unwrap().is_empty());
        assert!(env_keys("\n\n# only a comment\n").unwrap().is_empty());
    }

    #[test]
    fn a_file_without_a_trailing_newline_lists_its_last_key() {
        assert_eq!(env_keys("A=1\nB=2").unwrap(), ["A", "B"]);
    }

    #[test]
    fn replace_changes_only_the_target_value() {
        let env = "# header\nA=1\n\nexport TOKEN=old # trailing\n  B = 'two'\n";
        assert_eq!(
            set(env, "TOKEN", "n$ew").unwrap(),
            "# header\nA=1\n\nexport TOKEN='n$ew'\n  B = 'two'\n"
        );
    }

    #[test]
    fn replace_keeps_the_separator_spacing_and_crlf() {
        let env = "A=1\r\n  B =  \"old\"\r\nC=3\r\n";
        assert_eq!(set(env, "B", "v").unwrap(), "A=1\r\n  B ='v'\r\nC=3\r\n");
    }

    #[test]
    fn replace_of_a_line_with_a_stray_cr_keeps_its_line_ending() {
        assert_eq!(set("A=a\r\r\nB=b\n", "A", "v").unwrap(), "A='v'\r\nB=b\n");
    }

    #[test]
    fn replace_of_the_last_line_without_a_newline_adds_none() {
        assert_eq!(set("A=1\nB=2", "B", "v").unwrap(), "A=1\nB='v'");
    }

    #[test]
    fn append_cases() {
        assert_eq!(set("A=1\n", "B", "v").unwrap(), "A=1\nB='v'\n");
        assert_eq!(set("A=1", "B", "v").unwrap(), "A=1\nB='v'\n");
        assert_eq!(set("A=1\r\n", "B", "v").unwrap(), "A=1\r\nB='v'\r\n");
        assert_eq!(set("", "B", "v").unwrap(), "B='v'\n");
    }

    #[test]
    fn a_key_only_inside_a_multi_line_value_is_not_a_match() {
        let env = "PEM='x\nB=inside\n'\n";
        assert_eq!(set(env, "B", "v").unwrap(), "PEM='x\nB=inside\n'\nB='v'\n");
    }

    #[test]
    fn a_prefix_of_another_key_is_not_a_match() {
        assert_eq!(set("AB=1\n", "A", "v").unwrap(), "AB=1\nA='v'\n");
    }

    #[test]
    fn duplicate_keys_anywhere_are_refused() {
        let e = set("A=1\nB=2\nA=3\n", "A", "v").unwrap_err();
        assert_eq!(
            e,
            EnvEditError::Repeated {
                keys: vec!["A".into()]
            }
        );
        let e = set("A=1\nB=2\nA=3\n", "B", "v").unwrap_err();
        assert!(e.to_string().contains("assigns A more than once"), "{e}");
    }

    #[test]
    fn unterminated_multi_line_and_colon_targets_are_refused() {
        assert!(matches!(
            set("A='open\nB=2\n", "B", "v").unwrap_err(),
            EnvEditError::Parse(_)
        ));
        assert!(matches!(
            set("A='l1\nl2'\nB=2\n", "A", "v").unwrap_err(),
            EnvEditError::MultiLine { line: 1, .. }
        ));
        assert!(matches!(
            set("A: 1\n", "A", "v").unwrap_err(),
            EnvEditError::Parse(EnvParseError::NotAnAssignment { line: 1 })
        ));
    }

    #[test]
    fn a_line_that_is_not_an_assignment_refuses_the_whole_file() {
        // A PEM file, an htpasswd file, a YAML file: no key list from any.
        for (content, line) in [
            ("-----BEGIN KEY-----\nabc\n-----END KEY-----\n", 1),
            ("alice:$apr1$x\n", 1),
            ("A=1\nservices:\n  web: {}\n", 2),
            ("A=1\n=2\n", 2),
            ("A=1\nB\n", 2),
            ("A=1\n export\n", 2),
            ("A=1\nexport B: 2\n", 2),
            ("A=1\n2B=2\n", 2),
        ] {
            assert_eq!(
                env_keys(content).unwrap_err(),
                EnvParseError::NotAnAssignment { line },
                "{content:?}"
            );
        }
        // Blank lines, whitespace-only lines and comments are fine; lines
        // inside a quoted multi-line value are value, not grammar.
        assert_eq!(
            env_keys("\n  \n# c\n   # c\nA='x\nnot a key\n'\nexport B=2\n").unwrap(),
            ["A", "B"]
        );
    }

    #[test]
    fn values_a_single_quote_cannot_hold_are_refused_without_echoing_them() {
        for v in [
            "",
            "CANARY'x",
            "CANARY\\x",
            "CANARY\0x",
            "CANARY\rx",
            "CANARY\nx",
        ] {
            let e = set("A=1\n", "A", v).unwrap_err();
            assert!(!e.to_string().contains("CANARY"), "{e}");
            assert!(!format!("{e:?}").contains("CANARY"), "{e:?}");
        }
    }

    #[test]
    fn dollar_and_hash_and_spaces_are_written_literally() {
        assert_eq!(
            set("", "H", "$argon2id$v=19$m=65536 #x").unwrap(),
            "H='$argon2id$v=19$m=65536 #x'\n"
        );
    }

    #[test]
    fn env_value_reads_unambiguous_forms_verbatim() {
        let env = "A='a b#$\"'\nexport B=\"x y\"\nC=plain\r\nD ='spaced sep'\n";
        assert_eq!(env_value(env, &key("A")).unwrap(), Some("a b#$\""));
        assert_eq!(env_value(env, &key("B")).unwrap(), Some("x y"));
        assert_eq!(
            env_value(env, &key("C")).unwrap(),
            Some("plain"),
            "one CRLF is the line ending, not the value"
        );
        assert_eq!(env_value(env, &key("D")).unwrap(), Some("spaced sep"));
        assert_eq!(env_value(env, &key("E")).unwrap(), None);
        // What the splicer writes, the reader reads back.
        let written = splice_env_value("", &EnvSlot::Append, &key("K"), "v$1 #x");
        assert_eq!(env_value(&written, &key("K")).unwrap(), Some("v$1 #x"));
    }

    #[test]
    fn env_value_refuses_ambiguous_forms_without_echoing_them() {
        for line in [
            "A=CANARY # comment",
            "A= CANARY",
            "A= 'CANARY'",
            "A=CANARY\t",
            "A=\"CANARY\\n\"",
            "A=\"CANARY$HOME\"",
            "A='CANARY' # c",
            "A=CAN$ARY",
            "A='CANARY",
            "A=\"CANARY",
            // `\r\r\n`: one CRLF ends the line, the other `\r` is data.
            "A=CANARY\r\r",
        ] {
            let content = format!("Z=1\n{line}\n");
            match env_value(&content, &key("A")) {
                Err(e @ EnvEditError::UncopyableValue { .. }) => {
                    assert!(!e.to_string().contains("CANARY"), "{e}");
                    assert!(e.to_string().contains("line 2"), "{e}");
                }
                Err(EnvEditError::Parse(_)) => {}
                other => panic!("{line:?}: {other:?}"),
            }
        }
        for empty in ["A=\n", "A=''\n", "A=\"\"\n"] {
            assert!(
                matches!(
                    env_value(empty, &key("A")),
                    Err(EnvEditError::EmptyValue { .. })
                ),
                "{empty:?}"
            );
        }
        assert!(matches!(
            env_value("A=1\nA=2\n", &key("A")),
            Err(EnvEditError::Repeated { .. })
        ));
        assert!(matches!(
            env_value("A='l1\nl2'\n", &key("A")),
            Err(EnvEditError::MultiLine { .. })
        ));
    }

    #[test]
    fn value_lengths_drop_one_pair_of_quotes_and_trim_nothing() {
        let lens = env_value_lens(
            "# c\nA=abc\nB='hunter2'\nexport C = \"x y\"\nD=\nE='l1\nl2'\nF=a \r\nA=1\n",
        )
        .unwrap();
        let got: Vec<(&str, Option<u64>)> =
            lens.iter().map(|l| (l.key.as_str(), l.value_len)).collect();
        assert_eq!(
            got,
            [
                ("A", Some(3)),
                ("B", Some(7)),
                // The space after `=` is the value's: nothing is trimmed.
                ("C", Some(6)),
                ("D", Some(0)),
                ("E", None),
                ("F", Some(2)),
                ("A", Some(1)),
            ]
        );
        assert!(env_value_lens("A='open\n").is_err());
    }

    #[test]
    fn removing_a_key_drops_its_line_and_nothing_else() {
        let k = key("B");
        assert_eq!(
            remove_env_key("A=1\nB=2\nC=3\n", &k).unwrap().as_deref(),
            Some("A=1\nC=3\n")
        );
        assert_eq!(
            remove_env_key("A=1\r\n  export B = '2'\r\nC=3", &k)
                .unwrap()
                .as_deref(),
            Some("A=1\r\nC=3")
        );
        assert_eq!(
            remove_env_key("A=1\nB=2", &k).unwrap().as_deref(),
            Some("A=1\n")
        );
        assert_eq!(remove_env_key("B=2\n", &k).unwrap().as_deref(), Some(""));
        // `a\r\r\n` is the value `a\r` and one CRLF: both go with the line.
        assert_eq!(
            remove_env_key("B=a\r\r\nC=1\n", &k).unwrap().as_deref(),
            Some("C=1\n")
        );
        assert_eq!(remove_env_key("A=1\n", &k).unwrap(), None);
        assert!(matches!(
            remove_env_key("B=1\nB=2\n", &k),
            Err(EnvEditError::Repeated { .. })
        ));
        assert!(matches!(
            remove_env_key("B='l1\nl2'\nC=1\n", &k),
            Err(EnvEditError::MultiLine { .. })
        ));
        assert!(matches!(
            remove_env_key("not env\n", &k),
            Err(EnvEditError::Parse(_))
        ));
    }

    mod props {
        use proptest::prelude::*;

        use super::*;

        fn env_file() -> impl Strategy<Value = String> {
            proptest::collection::vec(
                prop_oneof![
                    "[A-Z_][A-Z0-9_]{0,4}=[a-z0-9 $#]{0,8}",
                    "export [A-Z_][A-Z0-9_]{0,4}=[a-z0-9]{0,8}",
                    "# [a-z ]{0,10}",
                    Just(String::new()),
                    "[A-Z]{1,3}='[a-z ]{0,6}'",
                    "[A-Z]{1,3}: [a-z]{0,4}",
                ],
                0..8,
            )
            .prop_flat_map(|lines| {
                prop_oneof![Just("\n"), Just("\r\n")].prop_map(move |eol| {
                    let mut s = lines.join(eol);
                    if !lines.is_empty() {
                        s.push_str(eol);
                    }
                    s
                })
            })
        }

        proptest! {
            /// Splicing changes only the slot's bytes: everything before the
            /// slot and everything after it is the file's own.
            #[test]
            fn splice_changes_only_the_slot(content in env_file(), k in "[A-Z_][A-Z0-9_]{0,3}", v in "[a-z0-9 $#]{1,6}") {
                let k = EnvKey::parse(&k).unwrap();
                if let Ok(slot) = locate_env_key(&content, &k) {
                    let out = splice_env_value(&content, &slot, &k, &v);
                    match slot {
                        EnvSlot::Replace(r) => {
                            prop_assert_eq!(&out[..r.start], &content[..r.start]);
                            prop_assert!(out.ends_with(&content[r.end..]));
                            prop_assert_eq!(&out[r.start..out.len() - (content.len() - r.end)], format!("'{v}'"));
                        }
                        EnvSlot::Append => {
                            prop_assert!(out.starts_with(&content));
                        }
                    }
                    // The key is now assigned exactly once, and listing
                    // round-trips.
                    let keys = env_keys(&out).unwrap();
                    prop_assert_eq!(keys.iter().filter(|x| *x == k.as_str()).count(), 1);
                }
            }

            /// Listing never panics and never returns a value.
            #[test]
            fn keys_are_keys(content in env_file()) {
                if let Ok(keys) = env_keys(&content) {
                    for k in keys {
                        prop_assert!(!k.is_empty());
                        prop_assert!(!k.contains(['=', ':', ' ', '\n', '\r']));
                    }
                }
            }
        }
    }

    #[test]
    fn assignment_values_are_read_as_compose_reads_them() {
        let text = concat!(
            "# comment\n",
            "A=plain # trailing\n",
            "export B='single # kept'\n",
            "C=\"dq \\\"x\\\"\\nnext\"\n",
            "D=\n",
            "E=\"multi\nline\"\n",
        );
        assert_eq!(
            assignment_values(text),
            vec!["plain", "single # kept", "dq \"x\"\nnext", "multi\nline"]
        );
        assert!(assignment_values("not an env file\n").is_empty());
    }
}
