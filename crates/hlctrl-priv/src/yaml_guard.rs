//! The refusals every YAML file this project reads shares: no anchors, no
//! aliases ([`find_anchor_or_alias`]) and no duplicate map keys
//! ([`check_duplicate_keys`]).
//!
//! The check is lexical, not a parse, so it cannot be bypassed by anything the
//! parser accepts: a `&` or `*` that begins a word (after whitespace, a line
//! start or a flow indicator) is refused wherever it appears, comments and
//! strings included. `a&b` and `a*b` are data and pass. The price is refusing a
//! comment such as `# the *arr stack`; write `arr` there.
//!
//! That is the rule for configuration (node policy, `server.yaml` sections,
//! `.hlctrl.yaml`). A compose file is judged by what the parser sees
//! ([`crate::yaml::scan::anchor_or_alias`]): a `*` or `&` in a comment or
//! scalar is data there.

/// Where an anchor or alias begins, 1-based.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchorAt {
    pub line: usize,
    pub column: usize,
    /// `&` (an anchor) or `*` (an alias).
    pub mark: char,
}

impl std::fmt::Display for AnchorAt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let what = if self.mark == '&' { "anchor" } else { "alias" };
        write!(
            f,
            "YAML {what} `{}` at line {}, column {} (anchors and aliases are not accepted)",
            self.mark, self.line, self.column
        )
    }
}

/// The first anchor or alias in `text`.
#[must_use]
pub fn find_anchor_or_alias(text: &str) -> Option<AnchorAt> {
    let (mut line, mut column) = (1usize, 0usize);
    let mut prev = '\n';
    for c in text.chars() {
        if c == '\n' {
            line += 1;
            column = 0;
        } else {
            column += 1;
        }
        if matches!(c, '&' | '*') && word_start(prev) {
            return Some(AnchorAt {
                line,
                column,
                mark: c,
            });
        }
        prev = c;
    }
    None
}

/// Why [`check_duplicate_keys`] refused a text.
#[derive(Debug)]
pub enum KeyCheckError {
    /// The text is not YAML (the parser also refuses a repeated key of one
    /// type, and a key repeated with another tag or quoting).
    Parse(crate::yaml::Error),
    /// A map holds two keys that are the same once scalars are read as text.
    Duplicate {
        /// The repeated key, as text.
        key: String,
    },
}

impl std::fmt::Display for KeyCheckError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Parse(e) => e.fmt(f),
            Self::Duplicate { key } => write!(f, "duplicate map key `{key}`"),
        }
    }
}

impl std::error::Error for KeyCheckError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Parse(e) => Some(e),
            Self::Duplicate { .. } => None,
        }
    }
}

/// Refuse a YAML text with a duplicate key in any map. Keys that differ only
/// in scalar type (`true` and `"true"`, `123` and `"123"`, `null` and
/// `"null"`) are the same key: a walk over the parser's events
/// ([`crate::yaml::scan::duplicate_key`]) finds them, whatever the YAML
/// library's own duplicate rule says. The text is then parsed
/// ([`crate::yaml::Profile::Generic`]: these texts are configuration, not
/// compose files), which refuses what is not YAML and more than one
/// document, reads `<<` as an ordinary key (the loader's own typed read
/// decides on it), and keeps a raw NEL, U+2028 or U+2029 as a character.
///
/// # Errors
///
/// [`KeyCheckError`].
pub fn check_duplicate_keys(text: &str) -> Result<(), KeyCheckError> {
    if let Some(key) = crate::yaml::scan::duplicate_key(text) {
        return Err(KeyCheckError::Duplicate { key });
    }
    crate::yaml::parse_value(
        text,
        crate::yaml::Profile::Generic,
        &crate::yaml::Rules::default(),
    )
    .map(drop)
    .map_err(KeyCheckError::Parse)
}

/// Whether a word can begin after `prev`.
fn word_start(prev: char) -> bool {
    prev.is_whitespace() || matches!(prev, '[' | '{' | ',' | ':' | '-' | '?' | '!' | '"' | '\'')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_anchors_and_aliases_with_their_position() {
        let a = find_anchor_or_alias("a: &x 1\nb: *x\n").unwrap();
        assert_eq!((a.line, a.column, a.mark), (1, 4, '&'));
        let b = find_anchor_or_alias("a: 1\nb: *x\n").unwrap();
        assert_eq!((b.line, b.column, b.mark), (2, 4, '*'));
        assert!(find_anchor_or_alias("- *x").is_some());
        assert!(find_anchor_or_alias("[ &x 1 ]").is_some());
        assert!(find_anchor_or_alias("# the *arr stack").is_some());
    }

    #[test]
    fn duplicate_keys_are_refused_across_scalar_types() {
        assert!(check_duplicate_keys("a: 1\nb:\n  c: 1\n").is_ok());
        for bad in [
            "a: 1\na: 2\n",
            "g: {true: [], \"true\": []}\n",
            "g: {123: 1, \"123\": 2}\n",
            "g: {null: 1, \"null\": 2}\n",
            "g: {0b11: a, 3: b}\n",
            "l:\n  - x: 1\n    x: 2\n",
        ] {
            assert!(check_duplicate_keys(bad).is_err(), "{bad}");
        }
    }

    /// Node policy is not read by compose: a raw NEL, U+2028 or U+2029 in a
    /// comment or a value is a character, not a refusal.
    #[test]
    fn a_raw_unicode_line_separator_is_accepted() {
        for sep in ['\u{85}', '\u{2028}', '\u{2029}'] {
            let text = format!("a: 1 # note{sep}more\nb: x{sep}y\n");
            assert!(check_duplicate_keys(&text).is_ok(), "{:?}", sep);
        }
    }

    #[test]
    fn data_with_the_characters_inside_a_word_passes() {
        for ok in ["a&b: 1", "x: a*b", "p: \"/**/.ssh\"", "p: /**/x", "k: v&w"] {
            assert_eq!(find_anchor_or_alias(ok), None, "{ok}");
        }
    }
}
