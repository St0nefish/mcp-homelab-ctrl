use std::io;
use std::path::Path;

use crate::error::DeployerError;
use crate::output;

const GLOBAL_HEADER: &str = "# Global environment variables";
const NODE_HEADER: &str = "# Node-specific environment variables";
const PROJECT_PATH_HEADER: &str = "# Project deployment path (from deploy.json)";
const PROJECT_HEADER: &str = "# Project-specific environment variables";

/// Read an env file, distinguishing "does not exist" (silent OK) from
/// "exists but unreadable" (returns `Err` with the underlying IO error,
/// so callers can emit a WARN rather than silently dropping variables).
fn read_env_file(path: &Path) -> Result<String, io::Error> {
    match std::fs::read_to_string(path) {
        Ok(content) => Ok(content.trim().to_string()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e),
    }
}

/// Validate that a `PROJECT_BASE_PATH` value is safe to embed in a `.env`
/// file.  Newlines, `=`, and null bytes would either corrupt the file or
/// inject extra variable definitions.
fn validate_project_base_path(path: &str) -> Result<(), DeployerError> {
    if path.contains('\n') || path.contains('\r') {
        return Err(DeployerError::Validation(
            "PROJECT_BASE_PATH must not contain newline characters".into(),
        ));
    }
    if path.contains('=') {
        return Err(DeployerError::Validation(
            "PROJECT_BASE_PATH must not contain '=' characters".into(),
        ));
    }
    if path.contains('\0') {
        return Err(DeployerError::Validation(
            "PROJECT_BASE_PATH must not contain null bytes".into(),
        ));
    }
    Ok(())
}

pub fn merge_env(
    global_env: Option<&Path>,
    node_env: Option<&Path>,
    project_env: Option<&Path>,
    project_path: &str,
) -> Result<String, DeployerError> {
    validate_project_base_path(project_path)?;

    let mut sections: Vec<String> = Vec::new();

    if let Some(path) = global_env {
        match read_env_file(path) {
            Ok(content) if !content.is_empty() => {
                sections.push(format!("{GLOBAL_HEADER}\n{content}"));
            }
            Ok(_) => {}
            Err(e) => {
                output::log_warn(&format!(
                    "Cannot read global env file {}: {e}",
                    path.display()
                ));
            }
        }
    }

    if let Some(path) = node_env {
        match read_env_file(path) {
            Ok(content) if !content.is_empty() => {
                sections.push(format!("{NODE_HEADER}\n{content}"));
            }
            Ok(_) => {}
            Err(e) => {
                output::log_warn(&format!(
                    "Cannot read node env file {}: {e}",
                    path.display()
                ));
            }
        }
    }

    sections.push(format!(
        "{PROJECT_PATH_HEADER}\nPROJECT_BASE_PATH={project_path}"
    ));

    if let Some(path) = project_env {
        match read_env_file(path) {
            Ok(content) if !content.is_empty() => {
                sections.push(format!("{PROJECT_HEADER}\n{content}"));
            }
            Ok(_) => {}
            Err(e) => {
                output::log_warn(&format!(
                    "Cannot read project env file {}: {e}",
                    path.display()
                ));
            }
        }
    }

    Ok(sections.join("\n\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn test_merge_all_present() {
        let dir = tempfile::tempdir().unwrap();

        let global = dir.path().join("global.env");
        let node = dir.path().join("node.env");
        let project = dir.path().join("project.env");

        std::fs::write(&global, "GLOBAL_VAR=hello").unwrap();
        std::fs::write(&node, "NODE_VAR=world").unwrap();
        std::fs::write(&project, "PROJECT_VAR=foo").unwrap();

        let result = merge_env(Some(&global), Some(&node), Some(&project), "/opt/myapp").unwrap();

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
        let result = merge_env(None, None, None, "/opt/myapp").unwrap();
        assert_eq!(
            result,
            "# Project deployment path (from deploy.json)\nPROJECT_BASE_PATH=/opt/myapp"
        );
    }

    #[test]
    fn test_merge_missing_files() {
        let missing = Path::new("/nonexistent/global.env");
        let result = merge_env(Some(missing), None, None, "/opt/myapp").unwrap();
        // Missing file should be skipped (empty content)
        assert!(!result.contains("# Global environment variables"));
        assert!(result.contains("PROJECT_BASE_PATH=/opt/myapp"));
    }

    #[test]
    fn test_merge_empty_files() {
        let dir = tempfile::tempdir().unwrap();
        let global = dir.path().join("global.env");
        std::fs::write(&global, "").unwrap();

        let result = merge_env(Some(&global), None, None, "/opt/myapp").unwrap();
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

        let result = merge_env(Some(&global), None, None, "/opt/myapp").unwrap();
        assert!(result.contains("TRIMMED=yes"));
    }

    #[test]
    fn test_merge_global_and_project_no_node() {
        let dir = tempfile::tempdir().unwrap();
        let global = dir.path().join("global.env");
        let project = dir.path().join("project.env");
        std::fs::write(&global, "GLOBAL_VAR=1").unwrap();
        std::fs::write(&project, "PROJECT_VAR=2").unwrap();

        let result = merge_env(Some(&global), None, Some(&project), "/opt/myapp").unwrap();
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

        let result = merge_env(None, Some(&node), Some(&project), "/opt/myapp").unwrap();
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

        let result = merge_env(Some(&global), Some(&node), Some(&project), "/opt/myapp").unwrap();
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
        let result = merge_env(None, None, None, "/some/path").unwrap();
        assert!(result.contains("PROJECT_BASE_PATH=/some/path"));
    }

    #[test]
    fn test_multi_line_env_file_content_preserved() {
        let dir = tempfile::tempdir().unwrap();
        let global = dir.path().join("global.env");
        std::fs::write(&global, "LINE1=a\nLINE2=b").unwrap();

        let result = merge_env(Some(&global), None, None, "/opt/myapp").unwrap();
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

        let result = merge_env(Some(&global), Some(&node), None, "/opt/myapp").unwrap();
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

        let result = merge_env(Some(&global), Some(&node), None, "/opt/myapp").unwrap();
        assert!(!result.contains("# Global environment variables"));
        assert!(result.contains("# Node-specific environment variables"));
    }

    // --- fix: warn on unreadable env file ---

    #[test]
    fn test_read_env_file_not_found_returns_empty() {
        let missing = Path::new("/nonexistent/path/global.env");
        let result = read_env_file(missing);
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), "");
    }

    #[test]
    fn test_read_env_file_permission_denied_returns_err() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret.env");
        std::fs::write(&path, "SECRET=hidden").unwrap();
        // Remove all permissions so read will fail with PermissionDenied
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();

        // Skip this test when running as root (root bypasses permission checks)
        if std::fs::read_to_string(&path).is_ok() {
            return;
        }

        let result = read_env_file(&path);
        assert!(result.is_err(), "expected Err for permission-denied file");
        let err = result.unwrap_err();
        assert_eq!(
            err.kind(),
            io::ErrorKind::PermissionDenied,
            "expected PermissionDenied, got: {err}"
        );
    }

    #[test]
    fn test_merge_env_with_unreadable_file_emits_warn_and_omits_section() {
        // When a file exists but is unreadable, merge_env should:
        // - not panic
        // - omit the section from the output (treats as empty after warning)
        // - still include the PROJECT_BASE_PATH section
        let dir = tempfile::tempdir().unwrap();
        let global = dir.path().join("global.env");
        std::fs::write(&global, "GLOBAL_VAR=hello").unwrap();
        std::fs::set_permissions(&global, std::fs::Permissions::from_mode(0o000)).unwrap();

        // Skip when running as root (permission check bypassed)
        if std::fs::read_to_string(&global).is_ok() {
            return;
        }

        let result = merge_env(Some(&global), None, None, "/opt/myapp").unwrap();
        // Section is omitted because the file could not be read
        assert!(
            !result.contains("# Global environment variables"),
            "unreadable file section should be omitted"
        );
        // Project path is still present
        assert!(result.contains("PROJECT_BASE_PATH=/opt/myapp"));
    }

    // --- fix: validate PROJECT_BASE_PATH ---

    #[test]
    fn test_project_base_path_with_newline_is_rejected() {
        let err = merge_env(None, None, None, "/opt/my\napp").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("newline"),
            "expected 'newline' in error: {msg}"
        );
    }

    #[test]
    fn test_project_base_path_with_carriage_return_is_rejected() {
        let err = merge_env(None, None, None, "/opt/my\rapp").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("newline"),
            "expected 'newline' in error: {msg}"
        );
    }

    #[test]
    fn test_project_base_path_with_equals_is_rejected() {
        let err = merge_env(None, None, None, "/opt/my=app").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("'='"), "expected \"'='\" in error: {msg}");
    }

    #[test]
    fn test_project_base_path_with_null_byte_is_rejected() {
        let err = merge_env(None, None, None, "/opt/my\0app").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("null"), "expected 'null' in error: {msg}");
    }

    #[test]
    fn test_project_base_path_normal_absolute_path_passes() {
        let result = merge_env(None, None, None, "/opt/myapp/deploy");
        assert!(
            result.is_ok(),
            "normal absolute path should be accepted, got: {:?}",
            result.unwrap_err()
        );
    }
}
