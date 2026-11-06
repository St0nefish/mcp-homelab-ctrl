//! Glob-based include/exclude filtering over project keys.
//!
//! Ported from the legacy docker-compose-controller `filter.rs`.
//! Adapted to operate on `ComposeTarget` instead of the dcc `Project` config
//! type.  Glob patterns match against the `key` field (`"<node>/<project>"`),
//! enabling both node-scoped patterns (e.g. `charlie/*`) and project-scoped
//! patterns (e.g. `*/myapp`).

use glob::{MatchOptions, Pattern, PatternError};

use crate::model::ComposeTarget;

/// A pattern the filter refuses.
#[derive(Debug, thiserror::Error)]
pub enum FilterError {
    /// An include or exclude glob that does not compile. Nothing is run: an
    /// exclude that was dropped would widen a destructive selection, so every
    /// pattern is checked before any target is filtered.
    #[error("invalid {kind} glob {pattern:?}: {source}")]
    InvalidPattern {
        /// `"include"` or `"exclude"`.
        kind: &'static str,
        pattern: String,
        #[source]
        source: PatternError,
    },
}

fn compile(kind: &'static str, patterns: &[String]) -> Result<Vec<Pattern>, FilterError> {
    patterns
        .iter()
        .map(|p| {
            Pattern::new(p).map_err(|source| FilterError::InvalidPattern {
                kind,
                pattern: p.clone(),
                source,
            })
        })
        .collect()
}

/// Refuse the selection if any include or exclude glob is invalid.
///
/// [`filter_targets`] applies the same check; a caller that discovers targets
/// first calls this before reaching out to any node.
pub fn validate_patterns(include: &[String], exclude: &[String]) -> Result<(), FilterError> {
    compile("include", include)?;
    compile("exclude", exclude)?;
    Ok(())
}

/// Keep targets whose key matches an include glob (if any) and no exclude glob.
///
/// Behaviour:
/// - If `include` is empty, all targets pass the include step.
/// - If `include` is non-empty, only targets whose `key` matches at least one
///   include pattern are kept.
/// - Targets whose `key` matches any exclude pattern are removed.
///
/// # Errors
///
/// [`FilterError::InvalidPattern`] for any include or exclude pattern that is
/// not a valid glob; no target is returned in that case.
///
/// Patterns match against the full `"<node>/<project>"` key.  Examples:
/// - `charlie/*` — all projects on the `charlie` node.
/// - `*/myapp` — the `myapp` project on every node.
/// - `charlie/infra` — exact match.
pub fn filter_targets(
    targets: Vec<ComposeTarget>,
    include: &[String],
    exclude: &[String],
) -> Result<Vec<ComposeTarget>, FilterError> {
    let include_patterns = compile("include", include)?;
    let exclude_patterns = compile("exclude", exclude)?;

    // Require a literal `/` separator so that bare `*` does not cross the
    // node/project boundary.  With this option `charlie/*` matches `charlie/myapp`
    // (the `*` spans only `myapp`, which contains no `/`) but `*` alone does
    // NOT match `charlie/myapp`.
    let opts = MatchOptions {
        require_literal_separator: true,
        ..Default::default()
    };

    Ok(targets
        .into_iter()
        .filter(|t| {
            (include_patterns.is_empty()
                || include_patterns
                    .iter()
                    .any(|pat| pat.matches_with(&t.key, opts)))
                && !exclude_patterns
                    .iter()
                    .any(|pat| pat.matches_with(&t.key, opts))
        })
        .collect())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal `ComposeTarget` with the given key parts.
    fn make_target(node: &str, project: &str) -> ComposeTarget {
        ComposeTarget::new(node, project, "host", "user", "/path/compose.yml")
    }

    fn keys(targets: &[ComposeTarget]) -> Vec<String> {
        targets.iter().map(|t| t.key.clone()).collect()
    }

    // -----------------------------------------------------------------------
    // Basic behaviour
    // -----------------------------------------------------------------------

    #[test]
    fn test_no_filters_returns_all() {
        let targets = vec![
            make_target("charlie", "alpha"),
            make_target("charlie", "beta"),
            make_target("charlie", "gamma"),
        ];
        let result = filter_targets(targets, &[], &[]).unwrap();
        assert_eq!(result.len(), 3);
    }

    #[test]
    fn test_empty_input_returns_empty() {
        let result = filter_targets(vec![], &[], &[]).unwrap();
        assert!(result.is_empty());
    }

    // -----------------------------------------------------------------------
    // Include filtering
    // -----------------------------------------------------------------------

    #[test]
    fn test_include_exact_match() {
        let targets = vec![make_target("charlie", "alpha"), make_target("charlie", "beta")];
        let include = vec!["charlie/alpha".to_string()];
        let result = filter_targets(targets, &include, &[]).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].key, "charlie/alpha");
    }

    #[test]
    fn test_include_wildcard_project() {
        let targets = vec![
            make_target("charlie", "web-app"),
            make_target("charlie", "web-api"),
            make_target("charlie", "db-main"),
        ];
        let include = vec!["charlie/web-*".to_string()];
        let result = filter_targets(targets, &include, &[]).unwrap();
        assert_eq!(result.len(), 2);
        let ks = keys(&result);
        assert!(ks.contains(&"charlie/web-app".to_string()));
        assert!(ks.contains(&"charlie/web-api".to_string()));
    }

    #[test]
    fn test_include_node_scoped_pattern() {
        // charlie/* — all projects on charlie, nothing from other nodes.
        let targets = vec![
            make_target("charlie", "alpha"),
            make_target("charlie", "beta"),
            make_target("node3", "alpha"),
        ];
        let include = vec!["charlie/*".to_string()];
        let result = filter_targets(targets, &include, &[]).unwrap();
        assert_eq!(result.len(), 2);
        assert!(result.iter().all(|t| t.node == "charlie"));
    }

    #[test]
    fn test_include_cross_node_pattern() {
        // */myapp — the myapp project on every node.
        let targets = vec![
            make_target("charlie", "myapp"),
            make_target("node3", "myapp"),
            make_target("charlie", "other"),
        ];
        let include = vec!["*/myapp".to_string()];
        let result = filter_targets(targets, &include, &[]).unwrap();
        assert_eq!(result.len(), 2);
        assert!(result.iter().all(|t| t.project == "myapp"));
    }

    #[test]
    fn test_include_multiple_patterns() {
        let targets = vec![
            make_target("charlie", "web-app"),
            make_target("charlie", "web-api"),
            make_target("charlie", "db-main"),
            make_target("charlie", "db-cache"),
            make_target("charlie", "redis"),
        ];
        let include = vec!["charlie/web-*".to_string(), "charlie/db-*".to_string()];
        let result = filter_targets(targets, &include, &[]).unwrap();
        assert_eq!(result.len(), 4);
        let ks = keys(&result);
        assert!(!ks.contains(&"charlie/redis".to_string()));
    }

    #[test]
    fn test_include_no_match_returns_empty() {
        let targets = vec![make_target("charlie", "alpha"), make_target("charlie", "beta")];
        let include = vec!["node3/*".to_string()];
        let result = filter_targets(targets, &include, &[]).unwrap();
        assert!(result.is_empty());
    }

    // -----------------------------------------------------------------------
    // Exclude filtering
    // -----------------------------------------------------------------------

    #[test]
    fn test_exclude_exact_match() {
        let targets = vec![make_target("charlie", "alpha"), make_target("charlie", "beta")];
        let exclude = vec!["charlie/alpha".to_string()];
        let result = filter_targets(targets, &[], &exclude).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].key, "charlie/beta");
    }

    #[test]
    fn test_exclude_wildcard() {
        let targets = vec![
            make_target("charlie", "web-app"),
            make_target("charlie", "web-api"),
            make_target("charlie", "db-main"),
            make_target("charlie", "db-cache"),
        ];
        let exclude = vec!["charlie/db-*".to_string()];
        let result = filter_targets(targets, &[], &exclude).unwrap();
        assert_eq!(result.len(), 2);
        assert!(result.iter().all(|t| t.project.starts_with("web-")));
    }

    #[test]
    fn test_exclude_node_scoped() {
        // Exclude everything on node3.
        let targets = vec![
            make_target("charlie", "alpha"),
            make_target("node3", "alpha"),
            make_target("node3", "beta"),
        ];
        let exclude = vec!["node3/*".to_string()];
        let result = filter_targets(targets, &[], &exclude).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].node, "charlie");
    }

    #[test]
    fn test_exclude_multiple_patterns() {
        let targets = vec![
            make_target("charlie", "web-app"),
            make_target("charlie", "web-api"),
            make_target("charlie", "db-main"),
            make_target("charlie", "db-cache"),
            make_target("charlie", "redis"),
        ];
        let exclude = vec!["charlie/web-*".to_string(), "charlie/db-*".to_string()];
        let result = filter_targets(targets, &[], &exclude).unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].key, "charlie/redis");
    }

    // -----------------------------------------------------------------------
    // Include + exclude combined
    // -----------------------------------------------------------------------

    #[test]
    fn test_include_and_exclude_combined() {
        let targets = vec![
            make_target("charlie", "web-app"),
            make_target("charlie", "web-api"),
            make_target("charlie", "web-admin"),
            make_target("charlie", "db-main"),
        ];
        let include = vec!["charlie/web-*".to_string()];
        let exclude = vec!["charlie/web-admin".to_string()];
        let result = filter_targets(targets, &include, &exclude).unwrap();
        assert_eq!(result.len(), 2);
        let ks = keys(&result);
        assert!(ks.contains(&"charlie/web-app".to_string()));
        assert!(ks.contains(&"charlie/web-api".to_string()));
    }

    // -----------------------------------------------------------------------
    // Invalid patterns are refused, never dropped
    // -----------------------------------------------------------------------

    fn refusal(include: &[&str], exclude: &[&str]) -> (&'static str, String) {
        let targets = vec![make_target("charlie", "alpha"), make_target("charlie", "beta")];
        let include: Vec<String> = include.iter().map(|s| s.to_string()).collect();
        let exclude: Vec<String> = exclude.iter().map(|s| s.to_string()).collect();
        let Err(FilterError::InvalidPattern { kind, pattern, .. }) =
            filter_targets(targets, &include, &exclude)
        else {
            panic!("an invalid glob must be refused");
        };
        assert!(validate_patterns(&include, &exclude).is_err());
        (kind, pattern)
    }

    #[test]
    fn test_invalid_include_pattern_is_refused() {
        // "[invalid" is not a valid glob pattern.
        assert_eq!(refusal(&["[invalid"], &[]), ("include", "[invalid".into()));
    }

    /// A dropped exclude would leave the excluded project in a destructive
    /// selection: it is refused instead.
    #[test]
    fn test_invalid_exclude_pattern_is_refused() {
        assert_eq!(refusal(&[], &["[invalid"]), ("exclude", "[invalid".into()));
    }

    #[test]
    fn test_one_invalid_pattern_among_valid_ones_is_refused() {
        assert_eq!(
            refusal(&["charlie/web-*", "[bad"], &["charlie/db-*"]),
            ("include", "[bad".into())
        );
        assert_eq!(
            refusal(&["charlie/*"], &["charlie/db-*", "[bad"]),
            ("exclude", "[bad".into())
        );
    }

    #[test]
    fn test_refusal_message_names_the_pattern() {
        let Err(e) = filter_targets(vec![], &[], &["[bad".to_string()]) else {
            panic!("refused");
        };
        let msg = e.to_string();
        assert!(msg.contains("exclude") && msg.contains("[bad"), "{msg}");
    }

    // -----------------------------------------------------------------------
    // Literal-separator semantics (`require_literal_separator: true`)
    // -----------------------------------------------------------------------

    #[test]
    fn test_bare_star_does_not_match_across_slash() {
        // With require_literal_separator, bare `*` must NOT match a key that
        // contains a `/`.  Previously (default options) `*` would match everything.
        let targets = vec![make_target("charlie", "myapp")];
        let include = vec!["*".to_string()];
        let result = filter_targets(targets, &include, &[]).unwrap();
        assert!(
            result.is_empty(),
            "bare '*' must not match 'charlie/myapp' (crosses the slash boundary)"
        );
    }

    #[test]
    fn test_node_star_matches_all_projects_on_that_node() {
        // `charlie/*` should match `charlie/myapp` — the `*` only spans `myapp`,
        // which contains no `/`.
        let targets = vec![make_target("charlie", "myapp")];
        let include = vec!["charlie/*".to_string()];
        let result = filter_targets(targets, &include, &[]).unwrap();
        assert_eq!(
            result.len(),
            1,
            "'charlie/*' must match 'charlie/myapp'; got: {result:?}"
        );
        assert_eq!(result[0].key, "charlie/myapp");
    }

    #[test]
    fn test_star_project_matches_across_nodes() {
        // `*/myapp` should match `charlie/myapp` — the `*` only spans `charlie`.
        let targets = vec![make_target("charlie", "myapp")];
        let include = vec!["*/myapp".to_string()];
        let result = filter_targets(targets, &include, &[]).unwrap();
        assert_eq!(
            result.len(),
            1,
            "'*/myapp' must match 'charlie/myapp'; got: {result:?}"
        );
        assert_eq!(result[0].key, "charlie/myapp");
    }

    #[test]
    fn test_node_star_does_not_match_different_node() {
        // `charlie/*` must NOT match `node3/myapp`.
        let targets = vec![make_target("node3", "myapp")];
        let include = vec!["charlie/*".to_string()];
        let result = filter_targets(targets, &include, &[]).unwrap();
        assert!(
            result.is_empty(),
            "'charlie/*' must not match 'node3/myapp'; got: {result:?}"
        );
    }
}
