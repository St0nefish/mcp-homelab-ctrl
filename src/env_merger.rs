use std::path::Path;

const GLOBAL_HEADER: &str = "# Global environment variables";
const NODE_HEADER: &str = "# Node-specific environment variables";
const PROJECT_PATH_HEADER: &str = "# Project deployment path (from deploy.json)";
const PROJECT_HEADER: &str = "# Project-specific environment variables";

fn read_env_file(path: &Path) -> String {
    match std::fs::read_to_string(path) {
        Ok(content) => content.trim().to_string(),
        Err(_) => String::new(),
    }
}

pub fn merge_env(
    global_env: Option<&Path>,
    node_env: Option<&Path>,
    project_env: Option<&Path>,
    project_path: &str,
) -> String {
    let mut sections: Vec<String> = Vec::new();

    if let Some(path) = global_env {
        let content = read_env_file(path);
        if !content.is_empty() {
            sections.push(format!("{GLOBAL_HEADER}\n{content}"));
        }
    }

    if let Some(path) = node_env {
        let content = read_env_file(path);
        if !content.is_empty() {
            sections.push(format!("{NODE_HEADER}\n{content}"));
        }
    }

    sections.push(format!(
        "{PROJECT_PATH_HEADER}\nPROJECT_BASE_PATH={project_path}"
    ));

    if let Some(path) = project_env {
        let content = read_env_file(path);
        if !content.is_empty() {
            sections.push(format!("{PROJECT_HEADER}\n{content}"));
        }
    }

    sections.join("\n\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_merge_all_present() {
        let dir = tempfile::tempdir().unwrap();

        let global = dir.path().join("global.env");
        let node = dir.path().join("node.env");
        let project = dir.path().join("project.env");

        std::fs::write(&global, "GLOBAL_VAR=hello").unwrap();
        std::fs::write(&node, "NODE_VAR=world").unwrap();
        std::fs::write(&project, "PROJECT_VAR=foo").unwrap();

        let result = merge_env(Some(&global), Some(&node), Some(&project), "/opt/myapp");

        assert!(result.contains("# Global environment variables"));
        assert!(result.contains("GLOBAL_VAR=hello"));
        assert!(result.contains("# Node-specific environment variables"));
        assert!(result.contains("NODE_VAR=world"));
        assert!(result.contains("PROJECT_BASE_PATH=/opt/myapp"));
        assert!(result.contains("# Project-specific environment variables"));
        assert!(result.contains("PROJECT_VAR=foo"));
    }

    #[test]
    fn test_merge_only_project_path() {
        let result = merge_env(None, None, None, "/opt/myapp");
        assert_eq!(
            result,
            "# Project deployment path (from deploy.json)\nPROJECT_BASE_PATH=/opt/myapp"
        );
    }

    #[test]
    fn test_merge_missing_files() {
        let missing = Path::new("/nonexistent/global.env");
        let result = merge_env(Some(missing), None, None, "/opt/myapp");
        // Missing file should be skipped (empty content)
        assert!(!result.contains("# Global environment variables"));
        assert!(result.contains("PROJECT_BASE_PATH=/opt/myapp"));
    }

    #[test]
    fn test_merge_empty_files() {
        let dir = tempfile::tempdir().unwrap();
        let global = dir.path().join("global.env");
        std::fs::write(&global, "").unwrap();

        let result = merge_env(Some(&global), None, None, "/opt/myapp");
        // Empty file should be skipped
        assert!(!result.contains("# Global environment variables"));
    }

    #[test]
    fn test_merge_whitespace_trimming() {
        let dir = tempfile::tempdir().unwrap();
        let global = dir.path().join("global.env");
        let mut f = std::fs::File::create(&global).unwrap();
        writeln!(f, "  TRIMMED=yes  ").unwrap();
        writeln!(f).unwrap();

        let result = merge_env(Some(&global), None, None, "/opt/myapp");
        assert!(result.contains("TRIMMED=yes"));
    }

    #[test]
    fn test_merge_global_and_project_no_node() {
        let dir = tempfile::tempdir().unwrap();
        let global = dir.path().join("global.env");
        let project = dir.path().join("project.env");
        std::fs::write(&global, "GLOBAL_VAR=1").unwrap();
        std::fs::write(&project, "PROJECT_VAR=2").unwrap();

        let result = merge_env(Some(&global), None, Some(&project), "/opt/myapp");
        assert!(result.contains("# Global environment variables"));
        assert!(result.contains("# Project-specific environment variables"));
        assert!(!result.contains("# Node-specific environment variables"));
    }

    #[test]
    fn test_merge_node_and_project_no_global() {
        let dir = tempfile::tempdir().unwrap();
        let node = dir.path().join("node.env");
        let project = dir.path().join("project.env");
        std::fs::write(&node, "NODE_VAR=1").unwrap();
        std::fs::write(&project, "PROJECT_VAR=2").unwrap();

        let result = merge_env(None, Some(&node), Some(&project), "/opt/myapp");
        assert!(result.contains("# Node-specific environment variables"));
        assert!(!result.contains("# Global environment variables"));
    }

    #[test]
    fn test_merge_section_ordering_global_before_node_before_project() {
        let dir = tempfile::tempdir().unwrap();
        let global = dir.path().join("global.env");
        let node = dir.path().join("node.env");
        let project = dir.path().join("project.env");
        std::fs::write(&global, "G=1").unwrap();
        std::fs::write(&node, "N=1").unwrap();
        std::fs::write(&project, "P=1").unwrap();

        let result = merge_env(Some(&global), Some(&node), Some(&project), "/opt/myapp");
        let global_pos = result.find("# Global environment variables").unwrap();
        let node_pos = result
            .find("# Node-specific environment variables")
            .unwrap();
        let project_pos = result
            .find("# Project-specific environment variables")
            .unwrap();
        assert!(global_pos < node_pos);
        assert!(node_pos < project_pos);
    }

    #[test]
    fn test_project_base_path_always_present_with_all_none() {
        let result = merge_env(None, None, None, "/some/path");
        assert!(result.contains("PROJECT_BASE_PATH=/some/path"));
    }

    #[test]
    fn test_multi_line_env_file_content_preserved() {
        let dir = tempfile::tempdir().unwrap();
        let global = dir.path().join("global.env");
        std::fs::write(&global, "LINE1=a\nLINE2=b").unwrap();

        let result = merge_env(Some(&global), None, None, "/opt/myapp");
        assert!(result.contains("LINE1=a"));
        assert!(result.contains("LINE2=b"));
    }

    #[test]
    fn test_merge_global_and_node_no_project() {
        let dir = tempfile::tempdir().unwrap();
        let global = dir.path().join("global.env");
        let node = dir.path().join("node.env");
        std::fs::write(&global, "G=1").unwrap();
        std::fs::write(&node, "N=1").unwrap();

        let result = merge_env(Some(&global), Some(&node), None, "/opt/myapp");
        assert!(result.contains("# Global environment variables"));
        assert!(result.contains("# Node-specific environment variables"));
        assert!(!result.contains("# Project-specific environment variables"));
    }

    #[test]
    fn test_empty_global_file_with_node_present() {
        let dir = tempfile::tempdir().unwrap();
        let global = dir.path().join("global.env");
        let node = dir.path().join("node.env");
        std::fs::write(&global, "").unwrap();
        std::fs::write(&node, "NODE_VAR=1").unwrap();

        let result = merge_env(Some(&global), Some(&node), None, "/opt/myapp");
        assert!(!result.contains("# Global environment variables"));
        assert!(result.contains("# Node-specific environment variables"));
    }
}
