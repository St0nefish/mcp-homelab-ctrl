use anyhow::Result;
use std::fs;
use std::path::Path;

const COMPOSE_FILENAMES: &[&str] = &[
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
];

const DEFAULT_IGNORE_DIRS: &[&str] = &[".git", "repositories", "archive"];

#[derive(Debug, Clone)]
pub struct DiscoveredProject {
    pub key: String,
    pub relative_path: String,
    pub compose_file: String,
}

/// Discover compose files using default ignore dirs.
pub fn discover_compose_files(base_path: &Path) -> Result<Vec<DiscoveredProject>> {
    let defaults: Vec<String> = DEFAULT_IGNORE_DIRS.iter().map(|s| s.to_string()).collect();
    discover_compose_files_with_ignores(base_path, &defaults)
}

/// Discover compose files with a configurable ignore list.
pub fn discover_compose_files_with_ignores(
    base_path: &Path,
    ignore_dirs: &[String],
) -> Result<Vec<DiscoveredProject>> {
    let mut projects = Vec::new();
    walk_directory(base_path, base_path, &mut projects, ignore_dirs)?;
    projects.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(projects)
}

fn walk_directory(
    base: &Path,
    current: &Path,
    projects: &mut Vec<DiscoveredProject>,
    ignore_dirs: &[String],
) -> Result<()> {
    let entries = match fs::read_dir(current) {
        Ok(entries) => entries,
        Err(_) => return Ok(()),
    };

    // Check for compose files in the current directory
    for filename in COMPOSE_FILENAMES {
        if current.join(filename).exists() {
            let relative = current
                .strip_prefix(base)
                .unwrap_or(current)
                .to_string_lossy()
                .to_string();

            if !relative.is_empty() {
                let key = relative.replace('/', "-");
                projects.push(DiscoveredProject {
                    key,
                    relative_path: relative,
                    compose_file: filename.to_string(),
                });
            }
            // Found a compose file, don't look for more in this dir
            break;
        }
    }

    // Recurse into subdirectories
    let mut dirs: Vec<_> = entries
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().map(|ft| ft.is_dir()).unwrap_or(false))
        .collect();
    dirs.sort_by_key(|e| e.file_name());

    for entry in dirs {
        let name = entry.file_name();
        let name_str = name.to_string_lossy();

        // Skip ignored and hidden directories
        if ignore_dirs.iter().any(|d| d == name_str.as_ref()) || name_str.starts_with('.') {
            continue;
        }

        walk_directory(base, &entry.path(), projects, ignore_dirs)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_discover_compose_files() {
        let tmp = TempDir::new().unwrap();
        let base = tmp.path();

        // Create project dirs with compose files
        fs::create_dir_all(base.join("web/app")).unwrap();
        fs::write(base.join("web/app/docker-compose.yml"), "version: '3'").unwrap();

        fs::create_dir_all(base.join("db")).unwrap();
        fs::write(base.join("db/compose.yml"), "version: '3'").unwrap();

        // Hidden dir should be skipped
        fs::create_dir_all(base.join(".hidden")).unwrap();
        fs::write(base.join(".hidden/docker-compose.yml"), "version: '3'").unwrap();

        let projects = discover_compose_files(base).unwrap();
        assert_eq!(projects.len(), 2);
        assert_eq!(projects[0].key, "db");
        assert_eq!(projects[0].compose_file, "compose.yml");
        assert_eq!(projects[1].key, "web-app");
        assert_eq!(projects[1].relative_path, "web/app");
    }

    #[test]
    fn test_ignore_dirs_skipped() {
        let tmp = TempDir::new().unwrap();
        let base = tmp.path();

        for dir in &[".git", "repositories", "archive"] {
            fs::create_dir_all(base.join(dir)).unwrap();
            fs::write(base.join(dir).join("docker-compose.yml"), "version: '3'").unwrap();
        }

        let projects = discover_compose_files(base).unwrap();
        assert!(projects.is_empty());
    }

    #[test]
    fn test_compose_filename_priority() {
        let tmp = TempDir::new().unwrap();
        let base = tmp.path();

        fs::create_dir_all(base.join("proj")).unwrap();
        // Both files exist; docker-compose.yml should be preferred (it's checked first)
        fs::write(base.join("proj/docker-compose.yml"), "version: '3'").unwrap();
        fs::write(base.join("proj/compose.yml"), "version: '3'").unwrap();

        let projects = discover_compose_files(base).unwrap();
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].compose_file, "docker-compose.yml");
    }

    #[test]
    fn test_yaml_vs_yml_priority() {
        let tmp = TempDir::new().unwrap();
        let base = tmp.path();

        // docker-compose.yaml should beat compose.yaml (priority order)
        fs::create_dir_all(base.join("proj")).unwrap();
        fs::write(base.join("proj/docker-compose.yaml"), "version: '3'").unwrap();
        fs::write(base.join("proj/compose.yaml"), "version: '3'").unwrap();

        let projects = discover_compose_files(base).unwrap();
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].compose_file, "docker-compose.yaml");
    }

    #[test]
    fn test_deeply_nested_directory_key() {
        let tmp = TempDir::new().unwrap();
        let base = tmp.path();

        fs::create_dir_all(base.join("a/b/c")).unwrap();
        fs::write(base.join("a/b/c/docker-compose.yml"), "version: '3'").unwrap();

        let projects = discover_compose_files(base).unwrap();
        assert_eq!(projects.len(), 1);
        assert_eq!(projects[0].key, "a-b-c");
        assert_eq!(projects[0].relative_path, "a/b/c");
    }

    #[test]
    fn test_compose_at_base_path_skipped() {
        let tmp = TempDir::new().unwrap();
        let base = tmp.path();

        // Compose file at the base path itself should be skipped (relative path is empty)
        fs::write(base.join("docker-compose.yml"), "version: '3'").unwrap();

        let projects = discover_compose_files(base).unwrap();
        assert!(projects.is_empty());
    }

    #[test]
    fn test_results_sorted_alphabetically() {
        let tmp = TempDir::new().unwrap();
        let base = tmp.path();

        for name in &["zebra", "alpha", "mango"] {
            fs::create_dir_all(base.join(name)).unwrap();
            fs::write(base.join(name).join("docker-compose.yml"), "version: '3'").unwrap();
        }

        let projects = discover_compose_files(base).unwrap();
        let keys: Vec<&str> = projects.iter().map(|p| p.key.as_str()).collect();
        assert_eq!(keys, vec!["alpha", "mango", "zebra"]);
    }

    #[test]
    fn test_empty_base_directory() {
        let tmp = TempDir::new().unwrap();
        let projects = discover_compose_files(tmp.path()).unwrap();
        assert!(projects.is_empty());
    }
}
