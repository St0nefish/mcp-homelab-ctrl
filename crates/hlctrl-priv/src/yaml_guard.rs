//! The refusals every YAML file this project reads shares: no anchors, no
//! aliases ([`find_anchor_or_alias`]) and no duplicate map keys
//! ([`check_duplicate_keys`]).
//!
//! The check is lexical, not a parse, so it cannot be bypassed by anything the
//! parser accepts: a `&` or `*` that begins a word (after whitespace, a line
//! start or a flow indicator) is refused wherever it appears, comments and
//! strings included. `a&b` and `a*b` are data and pass. The price is refusing a
//! comment such as `# the *arr stack`; write `arr` there.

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
    /// The text is not YAML (the parser also refuses a repeated key of one type).
    Parse(serde_yaml_ng::Error),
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

/// Refuse a YAML text with a duplicate key in any map. A typed parse lets the
/// later entry replace the earlier one; this untyped pre-pass is the refusal
/// TOML gives for free. Keys that differ only in scalar type (`true` and
/// `"true"`, `123` and `"123"`, `null` and `"null"`) are the same key.
///
/// # Errors
///
/// [`KeyCheckError`].
pub fn check_duplicate_keys(text: &str) -> Result<(), KeyCheckError> {
    let value: serde_yaml_ng::Value =
        serde_yaml_ng::from_str(text).map_err(KeyCheckError::Parse)?;
    walk(&value)
}

fn key_text(k: &serde_yaml_ng::Value) -> String {
    use serde_yaml_ng::Value;
    match k {
        Value::Null => "null".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        other => serde_yaml_ng::to_string(other).unwrap_or_default(),
    }
}

fn walk(v: &serde_yaml_ng::Value) -> Result<(), KeyCheckError> {
    use serde_yaml_ng::Value;
    match v {
        Value::Mapping(m) => {
            let mut seen = std::collections::HashSet::new();
            for (k, child) in m {
                let key = key_text(k);
                if !seen.insert(key.clone()) {
                    return Err(KeyCheckError::Duplicate { key });
                }
                walk(child)?;
            }
            Ok(())
        }
        Value::Sequence(s) => s.iter().try_for_each(walk),
        Value::Tagged(t) => walk(&t.value),
        _ => Ok(()),
    }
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
            "l:\n  - x: 1\n    x: 2\n",
        ] {
            assert!(check_duplicate_keys(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn data_with_the_characters_inside_a_word_passes() {
        for ok in ["a&b: 1", "x: a*b", "p: \"/**/.ssh\"", "p: /**/x", "k: v&w"] {
            assert_eq!(find_anchor_or_alias(ok), None, "{ok}");
        }
    }
}
