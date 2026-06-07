use crate::config::Project;
use glob::Pattern;
use std::collections::BTreeMap;

/// Filter projects by include/exclude glob patterns.
///
/// - If `include_patterns` is empty, base set is all non-excluded projects
/// - If `include_patterns` is non-empty, override exclude flags and match all projects
/// - Then apply `exclude_patterns` to remove matches
pub fn filter_projects<'a>(
    projects: &'a BTreeMap<String, Project>,
    include_patterns: &[String],
    exclude_patterns: &[String],
) -> Vec<(&'a String, &'a Project)> {
    let base: Vec<(&String, &Project)> = if include_patterns.is_empty() {
        projects.iter().filter(|(_, p)| !p.exclude).collect()
    } else {
        let patterns: Vec<Pattern> = include_patterns
            .iter()
            .filter_map(|p| Pattern::new(p).ok())
            .collect();
        projects
            .iter()
            .filter(|(key, _)| patterns.iter().any(|pat| pat.matches(key)))
            .collect()
    };

    if exclude_patterns.is_empty() {
        return base;
    }

    let exclude: Vec<Pattern> = exclude_patterns
        .iter()
        .filter_map(|p| Pattern::new(p).ok())
        .collect();

    base.into_iter()
        .filter(|(key, _)| !exclude.iter().any(|pat| pat.matches(key)))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_projects(keys: &[&str]) -> BTreeMap<String, Project> {
        keys.iter()
            .map(|k| {
                (
                    k.to_string(),
                    Project {
                        path: k.to_string(),
                        compose_name: "docker-compose.yml".to_string(),
                        exclude: false,
                    },
                )
            })
            .collect()
    }

    #[test]
    fn test_no_filters_returns_all() {
        let projects = make_projects(&["alpha", "beta", "gamma"]);
        let result = filter_projects(&projects, &[], &[]);
        assert_eq!(result.len(), 3);
    }

    #[test]
    fn test_include_filter() {
        let projects = make_projects(&["web-app", "web-api", "db-main", "db-cache"]);
        let result = filter_projects(&projects, &["web-*".to_string()], &[]);
        assert_eq!(result.len(), 2);
        assert!(result.iter().all(|(k, _)| k.starts_with("web-")));
    }

    #[test]
    fn test_exclude_filter() {
        let projects = make_projects(&["web-app", "web-api", "db-main", "db-cache"]);
        let result = filter_projects(&projects, &[], &["db-*".to_string()]);
        assert_eq!(result.len(), 2);
        assert!(result.iter().all(|(k, _)| k.starts_with("web-")));
    }

    #[test]
    fn test_include_overrides_exclude_flag() {
        let mut projects = make_projects(&["alpha", "beta"]);
        projects.get_mut("alpha").unwrap().exclude = true;
        // Without include, alpha is excluded
        let result = filter_projects(&projects, &[], &[]);
        assert_eq!(result.len(), 1);
        // With include pattern, exclude flag is ignored
        let result = filter_projects(&projects, &["alpha".to_string()], &[]);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].0, "alpha");
    }

    #[test]
    fn test_include_and_exclude_combined() {
        let projects = make_projects(&["web-app", "web-api", "web-admin", "db-main"]);
        let result = filter_projects(
            &projects,
            &["web-*".to_string()],
            &["web-admin".to_string()],
        );
        assert_eq!(result.len(), 2);
        let keys: Vec<&str> = result.iter().map(|(k, _)| k.as_str()).collect();
        assert!(keys.contains(&"web-app"));
        assert!(keys.contains(&"web-api"));
    }

    #[test]
    fn test_multiple_include_patterns() {
        let projects = make_projects(&["web-app", "web-api", "db-main", "db-cache", "redis"]);
        let result = filter_projects(&projects, &["web-*".to_string(), "db-*".to_string()], &[]);
        assert_eq!(result.len(), 4);
        let keys: Vec<&str> = result.iter().map(|(k, _)| k.as_str()).collect();
        assert!(!keys.contains(&"redis"));
    }

    #[test]
    fn test_multiple_exclude_patterns() {
        let projects = make_projects(&["web-app", "web-api", "db-main", "db-cache", "redis"]);
        let result = filter_projects(&projects, &[], &["web-*".to_string(), "db-*".to_string()]);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].0, "redis");
    }

    #[test]
    fn test_invalid_glob_pattern_silently_dropped() {
        let projects = make_projects(&["alpha", "beta"]);
        // "[invalid" is an invalid glob — should be silently skipped
        let result = filter_projects(&projects, &["[invalid".to_string()], &[]);
        // No valid patterns means nothing matches
        assert!(result.is_empty());
    }

    #[test]
    fn test_empty_project_map() {
        let projects = BTreeMap::new();
        let result = filter_projects(&projects, &[], &[]);
        assert!(result.is_empty());
    }

    #[test]
    fn test_all_projects_excluded_flag() {
        let mut projects = make_projects(&["alpha", "beta", "gamma"]);
        for (_, p) in projects.iter_mut() {
            p.exclude = true;
        }
        let result = filter_projects(&projects, &[], &[]);
        assert!(result.is_empty());
    }
}
