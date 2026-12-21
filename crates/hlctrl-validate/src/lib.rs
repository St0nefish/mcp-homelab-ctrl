//! Format checks run against candidate content before the file tools write it.
//!
//! The checks are syntax only and decided from the file's name. Validation
//! happens on the candidate, not on the file: a failure leaves the file
//! untouched. Compose files additionally face `docker compose config` on the
//! node (in `hlctrl-core`), which catches what a YAML parse cannot.
//!
//! This is the one crate that depends on a TOML parser; `.toml` files written
//! through the file tools are syntax-checked here and nowhere else in the
//! workspace is TOML parsed.

/// What kind of content a path holds, decided from its name alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContentKind {
    Yaml,
    Json,
    Toml,
    Env,
    /// A Docker Compose file specifically: a [`Yaml`][Self::Yaml] superset
    /// that additionally faces `docker compose config` on the node.
    Compose,
    /// Anything else. [`validate`] always accepts it: this layer has no
    /// opinion on a format it does not recognise.
    Unknown,
}

/// A candidate that failed its syntax check, with the parser's own message.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{message}")]
pub struct ValidationError {
    pub message: String,
}

impl ValidationError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

/// The compose file names Docker Compose itself looks for, checked
/// case-sensitively against the final path component.
const COMPOSE_FILE_NAMES: &[&str] = &[
    "compose.yaml",
    "compose.yml",
    "docker-compose.yaml",
    "docker-compose.yml",
];

/// Decide a path's [`ContentKind`] from its name.
///
/// Compose file names win over the general `.yaml`/`.yml` mapping, checked
/// first, since every compose file is also valid YAML but needs the extra
/// remote check. Matching is on the final path component: `.env`, `.env.local`,
/// `prod.env` (a name that is `.env`, starts with `.env.` or ends with `.env`) count as
/// [`ContentKind::Env`].
#[must_use]
pub fn kind_for(path: &str) -> ContentKind {
    let name = path.rsplit('/').next().unwrap_or(path);

    if COMPOSE_FILE_NAMES.contains(&name) {
        return ContentKind::Compose;
    }
    if name.ends_with(".yaml") || name.ends_with(".yml") {
        return ContentKind::Yaml;
    }
    if name.ends_with(".json") {
        return ContentKind::Json;
    }
    if name.ends_with(".toml") {
        return ContentKind::Toml;
    }
    if name == ".env" || name.starts_with(".env.") || name.ends_with(".env") {
        return ContentKind::Env;
    }
    ContentKind::Unknown
}

/// Parse `content` as `kind` and report a parse failure as a
/// [`ValidationError`], with the parser's own message preserved.
///
/// [`ContentKind::Unknown`] always succeeds: this layer has no format opinion
/// once the name doesn't match anything it recognises. [`ContentKind::Compose`]
/// is checked as YAML here, read as compose reads it: a raw NEL, U+2028 or
/// U+2029 is refused in a compose file and accepted in any other YAML file.
///
/// # Errors
///
/// [`ValidationError`] when `content` does not parse as `kind`.
pub fn validate(kind: ContentKind, content: &str) -> Result<(), ValidationError> {
    match kind {
        // A compose file is read as compose reads it: a raw NEL, U+2028 or
        // U+2029 is refused. Any other YAML file keeps one as a character.
        ContentKind::Compose => {
            hlctrl_priv::yaml::value(content).map_err(|e| ValidationError::new(e.to_string()))?;
        }
        ContentKind::Yaml => {
            hlctrl_priv::yaml::parse_value(
                content,
                hlctrl_priv::yaml::Profile::Generic,
                &hlctrl_priv::yaml::Rules::default(),
            )
            .map_err(|e| ValidationError::new(e.to_string()))?;
        }
        ContentKind::Json => {
            serde_json::from_str::<serde_json::Value>(content)
                .map_err(|e| ValidationError::new(e.to_string()))?;
        }
        ContentKind::Toml => {
            toml::from_str::<toml::Value>(content)
                .map_err(|e| ValidationError::new(e.to_string()))?;
        }
        ContentKind::Env => validate_env(content)?,
        ContentKind::Unknown => {}
    }
    Ok(())
}

/// `.env` syntax rules enforced here (deliberately permissive beyond this):
///
/// - A blank or whitespace-only line is allowed anywhere.
/// - A line whose first non-whitespace character is `#` is a comment.
/// - Every other line must be `KEY=VALUE`: `KEY` is non-empty and contains no
///   `=`; `VALUE` is everything after the first `=`, taken verbatim:
///   whatever quoting or escaping it contains is the value, not this
///   function's concern. Leading `export ` on a line is stripped before the
///   `KEY=VALUE` check, matching the common shell-sourced `.env` convention.
/// - A line with no `=` at all (and that isn't blank or a comment) is
///   rejected: it cannot be a variable assignment.
///
/// What this does **not** enforce: quoting style, escape sequences, or a
/// charset restriction on `KEY` beyond "no `=`". A stricter check would reject
/// real-world `.env` files this layer has no business rewriting.
fn validate_env(content: &str) -> Result<(), ValidationError> {
    for (i, raw_line) in content.lines().enumerate() {
        let trimmed_start = raw_line.trim_start();
        if trimmed_start.is_empty() || trimmed_start.starts_with('#') {
            continue;
        }
        let stripped = trimmed_start
            .strip_prefix("export ")
            .unwrap_or(trimmed_start);
        match stripped.split_once('=') {
            Some((key, _)) if !key.is_empty() => {}
            _ => {
                return Err(ValidationError::new(format!(
                    "line {}: not a KEY=VALUE assignment: {raw_line:?}",
                    i + 1
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_for_maps_compose_names() {
        for name in [
            "compose.yaml",
            "compose.yml",
            "docker-compose.yaml",
            "docker-compose.yml",
        ] {
            assert_eq!(
                kind_for(&format!("/srv/app/{name}")),
                ContentKind::Compose,
                "{name} must map to Compose"
            );
        }
    }

    #[test]
    fn kind_for_maps_yaml_json_and_toml() {
        assert_eq!(kind_for("/srv/app/routers.yaml"), ContentKind::Yaml);
        assert_eq!(kind_for("/srv/app/routers.yml"), ContentKind::Yaml);
        assert_eq!(kind_for("/srv/app/config.json"), ContentKind::Json);
        assert_eq!(kind_for("/srv/app/Cargo.toml"), ContentKind::Toml);
    }

    #[test]
    fn kind_for_maps_env_variants() {
        assert_eq!(kind_for("/srv/app/.env"), ContentKind::Env);
        assert_eq!(kind_for("/srv/app/.env.local"), ContentKind::Env);
        assert_eq!(kind_for("/srv/app/prod.env"), ContentKind::Env);
    }

    #[test]
    fn kind_for_name_matching_is_case_sensitive() {
        assert_eq!(kind_for("/srv/app/Compose.yaml"), ContentKind::Yaml);
        assert_eq!(kind_for("/srv/app/CONFIG.JSON"), ContentKind::Unknown);
        assert_eq!(kind_for("/srv/app/.ENV"), ContentKind::Unknown);
    }

    #[test]
    fn kind_for_defaults_to_unknown() {
        assert_eq!(kind_for("/srv/app/README.md"), ContentKind::Unknown);
        assert_eq!(kind_for("/srv/app/data.db"), ContentKind::Unknown);
    }

    #[test]
    fn accepts_valid_yaml_json_and_toml() {
        validate(ContentKind::Yaml, "a: 1\nb:\n  - 2\n").expect("valid yaml");
        validate(ContentKind::Compose, "services: {}\n").expect("valid compose yaml");
        validate(ContentKind::Json, r#"{"a": 1}"#).expect("valid json");
        validate(ContentKind::Toml, "[a]\nb = 1\n").expect("valid toml");
    }

    #[test]
    fn rejects_invalid_content_and_preserves_the_message() {
        for (kind, bad) in [
            (ContentKind::Yaml, "a: [1, 2\n"),
            (ContentKind::Json, "{a: 1,}"),
            (ContentKind::Toml, "[a\nb = 1\n"),
        ] {
            let err = validate(kind, bad).unwrap_err();
            assert!(!err.message.is_empty(), "{kind:?}");
        }
    }

    #[test]
    fn accepts_an_ordinary_env_file() {
        let content =
            "# a comment\n\nFOO=bar\nBAZ=\nQUOTED=\"hello world\"\nexport WITH_EXPORT=1\n";
        validate(ContentKind::Env, content).expect("valid env");
    }

    #[test]
    fn rejects_an_env_line_without_equals() {
        let err = validate(ContentKind::Env, "FOO=bar\nnotanassignment\n").unwrap_err();
        assert!(err.message.contains("line 2"), "got: {}", err.message);
    }

    #[test]
    fn rejects_an_env_line_with_an_empty_key() {
        assert!(validate(ContentKind::Env, "=novalue\n").is_err());
    }

    #[test]
    fn env_value_is_everything_after_the_first_equals() {
        validate(ContentKind::Env, "URL=postgres://u:p@h/db?a=b&c=d\n").expect("= in a value");
    }

    #[test]
    fn env_export_prefix_is_stripped_before_the_key_check() {
        assert!(validate(ContentKind::Env, "export =novalue\n").is_err());
        assert!(validate(ContentKind::Env, "export FOO\n").is_err());
    }

    /// Characterization of the YAML check (issue #347): pins what the
    /// `Yaml` and `Compose` kinds accept and refuse today, so a change of
    /// parser keeps the same verdicts. Both kinds are checked as YAML.
    const YAML_KINDS: [ContentKind; 2] = [ContentKind::Yaml, ContentKind::Compose];

    fn yaml_accepts(content: &str) {
        for kind in YAML_KINDS {
            validate(kind, content).unwrap_or_else(|e| panic!("{kind:?} {content:?}: {e}"));
        }
    }

    fn yaml_refuses(content: &str) {
        for kind in YAML_KINDS {
            let err = validate(kind, content).expect_err(content);
            assert!(!err.message.is_empty(), "{kind:?} {content:?}");
        }
    }

    #[test]
    fn yaml_empty_and_comment_only_documents_are_valid() {
        for ok in ["", "  \n\n", "# only a comment\n", "---\n", "just a string"] {
            yaml_accepts(ok);
        }
    }

    #[test]
    fn yaml_with_a_long_run_of_comments_is_valid() {
        // The shape of a compose file with tuning notes between a key and its
        // block, past the parser's cap on buffered comments (re-check that
        // 250 stays above it when the library is upgraded).
        let notes: String = (0..250).map(|i| format!("    # note {i}\n")).collect();
        yaml_accepts(&format!(
            "services:\n  llama:\n    image: x\n    command:\n{notes}      - --flag\n    labels:\n{notes}      a: b\n"
        ));
    }

    #[test]
    fn yaml_tab_indentation_is_refused_but_a_tab_in_a_flow_is_not() {
        yaml_refuses("a:\n\tb: 1\n");
        yaml_refuses("a:\n\t- b\n");
        // characterized: a tab separating tokens inside a flow mapping is accepted.
        yaml_accepts("a: {b:\t1}\n");
    }

    #[test]
    fn yaml_more_than_one_document_is_refused() {
        // characterized: a multi-document stream is an error for a typed
        // (single document) parse, with or without a leading `---`.
        yaml_refuses("---\na: 1\n---\nb: 2");
        yaml_refuses("a: 1\n---\nb: 2\n");
        // Even when the second document is empty of duplicates or the first
        // is followed by a `...` terminator.
        yaml_refuses("a: 1\n...\nb: 2\n");
        yaml_refuses("a: 1\n...\n---\nb: 2\n");
    }

    #[test]
    fn yaml_a_trailing_document_end_marker_is_accepted() {
        yaml_accepts("a: 1\n...\n");
        yaml_accepts("a: 1\n...");
    }

    #[test]
    fn yaml_duplicate_keys_are_refused() {
        yaml_refuses("a: 1\na: 2\n");
        yaml_refuses("x:\n  a: 1\n  a: 2\n");
        // characterized: a non-integer scalar key is compared by its text, so
        // `true` and "true" are refused; an integer key and its quoted spelling
        // are different keys.
        yaml_refuses("{true: 1, \"true\": 2}");
        yaml_accepts("{1: 1, \"1\": 2}");
    }

    #[test]
    fn yaml_anchors_aliases_and_merge_keys_parse_but_an_unknown_alias_does_not() {
        yaml_accepts("a: &x 1\nb: *x\n");
        yaml_accepts("a: &d {x: 1}\nb:\n  <<: *d\n  y: 2\n");
        yaml_refuses("b: *x\n");
    }

    #[test]
    fn yaml_tags_are_accepted() {
        for ok in [
            "a: !!str 1\n",
            "a: !custom foo\n",
            "a: !Foo {b: 1}\n",
            "a: !!binary aGVsbG8=\n",
        ] {
            yaml_accepts(ok);
        }
    }

    #[test]
    fn yaml_very_deep_nesting_is_refused_and_ordinary_nesting_is_not() {
        let nest = |n: usize| format!("{}1{}", "[".repeat(n), "]".repeat(n));
        yaml_accepts(&nest(20));
        // characterized: the parser has a recursion limit well below 200 levels.
        yaml_refuses(&nest(200));
        yaml_refuses(&nest(5000));
        let map: String = (0..200)
            .map(|i| format!("{}a:\n", "  ".repeat(i)))
            .collect::<String>()
            + &"  ".repeat(200)
            + "b: 1\n";
        yaml_refuses(&map);
    }

    #[test]
    fn yaml_syntax_errors_are_refused_with_a_message() {
        for bad in ["a: [1, 2\n", "a: 1\n b: 2\n", "a: \"unterminated\n"] {
            yaml_refuses(bad);
        }
    }

    #[test]
    fn yaml_odd_but_valid_documents_are_accepted() {
        for ok in [
            "\u{feff}a: 1\n",
            "a: 1\r\nb: 2\r\n",
            "~: 1\n",
            "? [a, b]\n: 1\n",
            "%YAML 1.2\n---\na: 1\n",
            "a: yes\nb: 0o17\nc: 0x1F\n",
        ] {
            yaml_accepts(ok);
        }
    }

    #[test]
    fn compose_a_raw_unicode_line_separator_is_refused_plain_yaml_keeps_it() {
        // compose breaks a line there, so the `env_file` behind the comment
        // is a key to it and not to this reader
        for sep in ['\u{2028}', '\u{2029}', '\u{85}'] {
            let text =
                format!("services:\n  web:\n    image: x # c{sep}    env_file: /etc/shadow\n");
            let e = validate(ContentKind::Compose, &text).unwrap_err();
            assert!(!e.message.contains("shadow"), "{}", e.message);
            // a YAML file compose does not read keeps it as a character
            validate(ContentKind::Yaml, &text).unwrap();
            validate(
                ContentKind::Yaml,
                &format!("a: 1 # note{sep}more\nb: x{sep}y\n"),
            )
            .unwrap();
        }
        // written as an escape it is the character
        yaml_accepts("a: \"x\\u2028y\\N\"\n");
    }

    #[test]
    fn unknown_always_passes() {
        validate(ContentKind::Unknown, "whatever garbage $$$ {{{ this is").unwrap();
    }
}
