//! Glob-based include/exclude filtering over project keys.
//!
//! Ported from `staging/docker-compose-controller/src/filter.rs`.
//! Adapted to operate on `ComposeTarget` instead of the dcc `Project` config
//! type.  Glob patterns match against the `key` field (`"<node>/<project>"`),
//! enabling both node-scoped patterns (e.g. `charlie/*`) and project-scoped
//! patterns (e.g. `*/myapp`).

use glob::{MatchOptions, Pattern};

use crate::model::ComposeTarget;

/// Keep targets whose key matches an include glob (if any) and no exclude glob.
///
/// Behaviour (identical to dcc's `filter_projects`):
/// - If `include` is empty, all targets pass the include step.
/// - If `include` is non-empty, only targets whose `key` matches at least one
///   include pattern are kept.
/// - Targets whose `key` matches any exclude pattern are removed.
/// - Invalid glob patterns are silently dropped (as dcc did).
///
/// Patterns match against the full `"<node>/<project>"` key.  Examples:
/// - `charlie/*` — all projects on the `charlie` node.
/// - `*/myapp` — the `myapp` project on every node.
/// - `charlie/infra` — exact match.
pub fn filter_targets(
    targets: Vec<ComposeTarget>,
    include: &[String],
    exclude: &[String],
) -> Vec<ComposeTarget> {
    // Require a literal `/` separator so that bare `*` does not cross the
    // node/project boundary.  With this option `charlie/*` matches `charlie/myapp`
    // (the `*` spans only `myapp`, which contains no `/`) but `*` alone does
    // NOT match `charlie/myapp`.
    let opts = MatchOptions {
        require_literal_separator: true,
        ..Default::default()
    };

    let base: Vec<ComposeTarget> = if include.is_empty() {
        targets
    } else {
        let patterns: Vec<Pattern> = include
            .iter()
            .filter_map(|p| Pattern::new(p).ok())
            .collect();
        targets
            .into_iter()
            .filter(|t| patterns.iter().any(|pat| pat.matches_with(&t.key, opts)))
            .collect()
    };

    if exclude.is_empty() {
        return base;
    }

    let excl_patterns: Vec<Pattern> = exclude
        .iter()
        .filter_map(|p| Pattern::new(p).ok())
        .collect();

    base.into_iter()
        .filter(|t| {
            !excl_patterns
                .iter()
                .any(|pat| pat.matches_with(&t.key, opts))
        })
        .collect()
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
        let result = filter_targets(targets, &[], &[]);
        assert_eq!(result.len(), 3);
    }

    #[test]
    fn test_empty_input_returns_empty() {
        let result = filter_targets(vec![], &[], &[]);
        assert!(result.is_empty());
    }

    // -----------------------------------------------------------------------
    // Include filtering
    // -----------------------------------------------------------------------

    #[test]
    fn test_include_exact_match() {
        let targets = vec![make_target("charlie", "alpha"), make_target("charlie", "beta")];
        let include = vec!["charlie/alpha".to_string()];
        let result = filter_targets(targets, &include, &[]);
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
        let result = filter_targets(targets, &include, &[]);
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
        let result = filter_targets(targets, &include, &[]);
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
        let result = filter_targets(targets, &include, &[]);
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
        let result = filter_targets(targets, &include, &[]);
        assert_eq!(result.len(), 4);
        let ks = keys(&result);
        assert!(!ks.contains(&"charlie/redis".to_string()));
    }

    #[test]
    fn test_include_no_match_returns_empty() {
        let targets = vec![make_target("charlie", "alpha"), make_target("charlie", "beta")];
        let include = vec!["node3/*".to_string()];
        let result = filter_targets(targets, &include, &[]);
        assert!(result.is_empty());
    }

    // -----------------------------------------------------------------------
    // Exclude filtering
    // -----------------------------------------------------------------------

    #[test]
    fn test_exclude_exact_match() {
        let targets = vec![make_target("charlie", "alpha"), make_target("charlie", "beta")];
        let exclude = vec!["charlie/alpha".to_string()];
        let result = filter_targets(targets, &[], &exclude);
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
        let result = filter_targets(targets, &[], &exclude);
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
        let result = filter_targets(targets, &[], &exclude);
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
        let result = filter_targets(targets, &[], &exclude);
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
        let result = filter_targets(targets, &include, &exclude);
        assert_eq!(result.len(), 2);
        let ks = keys(&result);
        assert!(ks.contains(&"charlie/web-app".to_string()));
        assert!(ks.contains(&"charlie/web-api".to_string()));
    }

    // -----------------------------------------------------------------------
    // Invalid patterns — silently dropped
    // -----------------------------------------------------------------------

    #[test]
    fn test_invalid_include_pattern_silently_dropped() {
        let targets = vec![make_target("charlie", "alpha"), make_target("charlie", "beta")];
        // "[invalid" is not a valid glob pattern — should be silently skipped.
        let include = vec!["[invalid".to_string()];
        // No valid patterns remain → nothing matches.
        let result = filter_targets(targets, &include, &[]);
        assert!(result.is_empty());
    }

    #[test]
    fn test_invalid_exclude_pattern_silently_dropped() {
        let targets = vec![make_target("charlie", "alpha")];
        let exclude = vec!["[invalid".to_string()];
        // Invalid exclude pattern is skipped → nothing excluded.
        let result = filter_targets(targets, &[], &exclude);
        assert_eq!(result.len(), 1);
    }

    #[test]
    fn test_mixed_valid_and_invalid_include_patterns() {
        // One invalid pattern, one valid — valid one should still work.
        let targets = vec![
            make_target("charlie", "web-app"),
            make_target("charlie", "db-main"),
        ];
        let include = vec!["[invalid".to_string(), "charlie/web-*".to_string()];
        let result = filter_targets(targets, &include, &[]);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].key, "charlie/web-app");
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
        let result = filter_targets(targets, &include, &[]);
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
        let result = filter_targets(targets, &include, &[]);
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
        let result = filter_targets(targets, &include, &[]);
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
        let result = filter_targets(targets, &include, &[]);
        assert!(
            result.is_empty(),
            "'charlie/*' must not match 'node3/myapp'; got: {result:?}"
        );
    }
}
