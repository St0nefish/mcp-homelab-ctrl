use anyhow::Result;
use std::fs;
use std::path::Path;

const COMPOSE_FILENAMES: &[&str] = &[
    "docker-compose.yml",
    "docker-compose.yaml",
    "compose.yml",
    "compose.yaml",
];

const IGNORE_DIRS: &[&str] = &[".git", "repositories", "archive"];

#[derive(Debug, Clone)]
pub struct DiscoveredProject {
    pub key: String,
    pub relative_path: String,
    pub compose_file: String,
}

pub fn discover_compose_files(base_path: &Path) -> Result<Vec<DiscoveredProject>> {
    let mut projects = Vec::new();
    walk_directory(base_path, base_path, &mut projects)?;
    projects.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(projects)
}

fn walk_directory(
    base: &Path,
    current: &Path,
    projects: &mut Vec<DiscoveredProject>,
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
        if IGNORE_DIRS.contains(&name_str.as_ref()) || name_str.starts_with('.') {
            continue;
        }

        walk_directory(base, &entry.path(), projects)?;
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
}
