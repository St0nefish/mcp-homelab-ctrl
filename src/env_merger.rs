use std::io;
use std::path::Path;

use crate::error::DeployerError;

const GLOBAL_HEADER: &str = "# Global environment variables";
const NODE_HEADER: &str = "# Node-specific environment variables";
const PROJECT_PATH_HEADER: &str = "# Project deployment path (from deploy.json)";
const PROJECT_HEADER: &str = "# Project-specific environment variables";

/// Read an env file, distinguishing "does not exist" (silent OK) from
/// "exists but unreadable" (returns `Err` with the underlying IO error,
/// so callers can emit a WARN rather than silently dropping variables).
///
/// # Line-whitespace contract
///
/// File-level leading and trailing whitespace (including newlines) is stripped
/// with `.trim()` before returning.  Individual lines are returned **verbatim**
/// — per-line trailing or leading spaces are **not** removed.
///
/// This means:
/// - `KEY=value  ` (trailing spaces) is preserved as `KEY=value  `.
///   Most `dotenv`-style parsers accept this, but be aware the trailing spaces
///   are part of the value.
/// - `  KEY=value` (leading spaces) produces a key that starts with spaces.
///   Such a key will NOT match any normally-exported shell variable and is
///   effectively a footgun.  Operators should avoid leading spaces in env files.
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

/// Extract env variable names from merged `.env` content, sorted alphabetically.
///
/// Lines that are comments (`#`-prefixed), blank, or do not contain `=` are
/// silently skipped.  Only the portion before the first `=` is returned as the
/// key name.
pub fn env_var_names(content: &str) -> Vec<String> {
    let mut names: Vec<String> = content
        .lines()
        .filter_map(|line| {
            let line = line.trim_start();
            if line.starts_with('#') || line.is_empty() {
                return None;
            }
            // Only process lines that contain `=`; lines without it (e.g. bare
            // section headers that slipped through) are silently skipped.
            let eq_pos = line.find('=')?;
            let key = &line[..eq_pos];
            if key.is_empty() {
                return None;
            }
            Some(key.to_string())
        })
        .collect();
    names.sort();
    names.dedup();
    names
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
                return Err(DeployerError::Io(e));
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
                return Err(DeployerError::Io(e));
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
                return Err(DeployerError::Io(e));
            }
        }
    }

    Ok(sections.join("\n\n"))
}

#[cfg(test)]
mod prop_tests {
    use super::*;
    use proptest::prelude::*;

    // Strategy that generates valid project paths: no \n, \r, =, or \0.
    fn valid_path_strategy() -> impl Strategy<Value = String> {
        "[a-zA-Z0-9/_\\-.]{1,64}".prop_map(|s| format!("/{s}"))
    }

    // Strategy that generates arbitrary env file lines.
    // Values avoid leading/trailing whitespace because read_env_file calls .trim()
    // on the whole file content; a trailing space on the last line would be stripped.
    // No null bytes (filesystem) or newlines within the line.
    fn env_line_strategy() -> impl Strategy<Value = String> {
        "[A-Z_][A-Z0-9_]{0,15}=[a-zA-Z0-9_\\-/\\.@:]{1,32}"
    }

    proptest! {
        // For any valid path (no forbidden chars), PROJECT_BASE_PATH is always in output.
        #[test]
        fn prop_project_base_path_always_present(path in valid_path_strategy()) {
            let result = merge_env(None, None, None, &path)
                .expect("valid path must not fail");
            prop_assert!(
                result.contains(&format!("PROJECT_BASE_PATH={path}")),
                "PROJECT_BASE_PATH missing for path={path:?}; output={result:?}"
            );
        }

        // Paths containing \n are always rejected.
        #[test]
        fn prop_newline_in_path_always_rejected(
            prefix in "[a-z/]{1,16}",
            suffix in "[a-z/]{1,16}"
        ) {
            let path = format!("{prefix}\n{suffix}");
            let result = merge_env(None, None, None, &path);
            prop_assert!(result.is_err(), "path with \\n must be rejected");
        }

        // Paths containing '=' are always rejected.
        #[test]
        fn prop_equals_in_path_always_rejected(
            prefix in "[a-z/]{1,16}",
            suffix in "[a-z/]{1,16}"
        ) {
            let path = format!("{prefix}={suffix}");
            let result = merge_env(None, None, None, &path);
            prop_assert!(result.is_err(), "path with '=' must be rejected");
        }

        // Any env file content that is a valid KEY=VALUE line (no null byte) survives
        // merge_env unchanged — the merger must not alter the content it reads.
        #[test]
        fn prop_env_content_preserved_verbatim(line in env_line_strategy()) {
            let dir = tempfile::tempdir().unwrap();
            let project = dir.path().join("project.env");
            std::fs::write(&project, &line).unwrap();

            let result = merge_env(None, None, Some(&project), "/opt/app")
                .expect("merge must succeed");
            prop_assert!(
                result.contains(&line),
                "env content not preserved: expected {line:?} in {result:?}"
            );
        }

        // When the same key appears in both global and project env files, the project
        // section always appears later in the merged output (positional override semantics).
        // Values are fixed-length hex strings to ensure neither is a prefix of the other.
        #[test]
        fn prop_project_section_after_global_section(
            key in "[A-Z_][A-Z0-9_]{0,15}",
            global_suffix in "[a-f0-9]{8}",
            project_suffix in "[a-f0-9]{8}"
        ) {
            // Ensure distinctly tagged values so `find` cannot confuse them.
            let global_val = format!("gbl{global_suffix}");
            let project_val = format!("prj{project_suffix}");

            let dir = tempfile::tempdir().unwrap();
            let global = dir.path().join("global.env");
            let project = dir.path().join("project.env");

            let global_line = format!("{key}={global_val}");
            let project_line = format!("{key}={project_val}");
            std::fs::write(&global, &global_line).unwrap();
            std::fs::write(&project, &project_line).unwrap();

            let result = merge_env(Some(&global), None, Some(&project), "/opt/app")
                .expect("merge must succeed");

            let gpos = result.find(&global_line).expect("global line must be present");
            let ppos = result.find(&project_line).expect("project line must be present");
            prop_assert!(
                ppos > gpos,
                "project section must follow global section for positional override; \
                 global_pos={gpos} project_pos={ppos}"
            );
        }
    }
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
    fn test_merge_env_with_unreadable_file_returns_err() {
        // When a file exists but is unreadable (permission denied), merge_env must
        // return Err — not silently skip the file and produce a half-configured .env.
        let dir = tempfile::tempdir().unwrap();
        let global = dir.path().join("global.env");
        std::fs::write(&global, "GLOBAL_VAR=hello").unwrap();
        std::fs::set_permissions(&global, std::fs::Permissions::from_mode(0o000)).unwrap();

        // Skip when running as root (permission check bypassed)
        if std::fs::read_to_string(&global).is_ok() {
            return;
        }

        let result = merge_env(Some(&global), None, None, "/opt/myapp");
        assert!(
            result.is_err(),
            "unreadable env file must abort merge with Err, not produce partial output"
        );
    }

    #[test]
    fn test_merge_env_unreadable_node_env_returns_err() {
        let dir = tempfile::tempdir().unwrap();
        let node = dir.path().join("node.env");
        std::fs::write(&node, "NODE_VAR=secret").unwrap();
        std::fs::set_permissions(&node, std::fs::Permissions::from_mode(0o000)).unwrap();

        if std::fs::read_to_string(&node).is_ok() {
            return;
        }

        let result = merge_env(None, Some(&node), None, "/opt/myapp");
        assert!(result.is_err(), "unreadable node env file must return Err");
    }

    #[test]
    fn test_merge_env_unreadable_project_env_returns_err() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("project.env");
        std::fs::write(&project, "PROJECT_VAR=secret").unwrap();
        std::fs::set_permissions(&project, std::fs::Permissions::from_mode(0o000)).unwrap();

        if std::fs::read_to_string(&project).is_ok() {
            return;
        }

        let result = merge_env(None, None, Some(&project), "/opt/myapp");
        assert!(
            result.is_err(),
            "unreadable project env file must return Err"
        );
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

    // =====================================================================
    // Unit-test gap closure: env value round-trip and special character handling
    // =====================================================================

    // 9. Value containing `=` is preserved literally in the merged output
    #[test]
    fn test_env_value_with_equals_sign() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("project.env");
        // KEY=VAL=WITH=EQUALS — only the first `=` is the separator; the rest
        // are part of the value and must survive the merge unchanged.
        std::fs::write(&project, "KEY=VAL=WITH=EQUALS").unwrap();

        let result = merge_env(None, None, Some(&project), "/opt/app").unwrap();
        assert!(
            result.contains("KEY=VAL=WITH=EQUALS"),
            "value with `=` should be preserved literally: {result}"
        );
    }

    // 10. Value containing spaces is preserved literally (no quoting added or removed)
    #[test]
    fn test_env_value_with_spaces() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("project.env");
        std::fs::write(&project, "KEY=value with spaces").unwrap();

        let result = merge_env(None, None, Some(&project), "/opt/app").unwrap();
        assert!(
            result.contains("KEY=value with spaces"),
            "value with spaces should be preserved literally: {result}"
        );
        // Must not gain wrapping quotes
        assert!(
            !result.contains("KEY=\"value with spaces\""),
            "merger must not add double-quotes: {result}"
        );
    }

    // 11. Value containing double quotes is preserved literally
    #[test]
    fn test_env_value_with_double_quotes() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("project.env");
        std::fs::write(&project, r#"KEY=value "with" quotes"#).unwrap();

        let result = merge_env(None, None, Some(&project), "/opt/app").unwrap();
        assert!(
            result.contains(r#"KEY=value "with" quotes"#),
            "value with double quotes should survive intact: {result}"
        );
    }

    // 12. Value containing `$` is preserved literally — merger does NOT expand variables
    #[test]
    fn test_env_value_with_dollar_sign() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("project.env");
        std::fs::write(&project, "KEY=$NOT_INTERPOLATED").unwrap();

        let result = merge_env(None, None, Some(&project), "/opt/app").unwrap();
        assert!(
            result.contains("KEY=$NOT_INTERPOLATED"),
            "$ must not be expanded by the merger: {result}"
        );
    }

    // 13. Project env overrides global env for keys with underscores and digits
    //     Precedence is positional (later section wins in most parsers), and the
    //     merged file preserves both entries; we verify the project value appears.
    #[test]
    fn test_env_merger_precedence_with_special_chars_in_keys() {
        let dir = tempfile::tempdir().unwrap();
        let global = dir.path().join("global.env");
        let project = dir.path().join("project.env");
        std::fs::write(&global, "DB_HOST_1=global-db").unwrap();
        std::fs::write(&project, "DB_HOST_1=project-db").unwrap();

        let result = merge_env(Some(&global), None, Some(&project), "/opt/app").unwrap();

        // Both sections are present in the output
        assert!(
            result.contains("DB_HOST_1=global-db"),
            "global value should be present: {result}"
        );
        assert!(
            result.contains("DB_HOST_1=project-db"),
            "project override should be present: {result}"
        );

        // The project section appears after the global section (later wins in shell-source order)
        let global_pos = result.find("DB_HOST_1=global-db").unwrap();
        let project_pos = result.find("DB_HOST_1=project-db").unwrap();
        assert!(
            project_pos > global_pos,
            "project override must appear after global entry so it takes precedence when sourced: {result}"
        );
    }

    // 14. PROJECT_BASE_PATH with a newline is rejected; the error propagates to the
    //     caller of merge_env (not silently swallowed or panicking)
    #[test]
    fn test_project_base_path_with_newline_rejected_propagates() {
        // Uses the same validation path introduced in #37.
        // Verifying the Err is actually returned to the caller (not panic / unwrap inside).
        let result = merge_env(None, None, None, "/opt/my\napp");
        assert!(
            result.is_err(),
            "merge_env must return Err when PROJECT_BASE_PATH contains a newline"
        );
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("newline") || msg.contains("PROJECT_BASE_PATH"),
            "error message should describe the problem: {msg}"
        );
    }

    // =====================================================================
    // #157 R5#9 — read_env_file line-whitespace contract
    // =====================================================================

    /// Trailing spaces on a line are preserved verbatim by read_env_file.
    /// Most dotenv parsers accept this (spaces become part of the value),
    /// but operators should be aware.
    #[test]
    fn test_read_env_file_trailing_spaces_preserved() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("project.env");
        // Write a line with explicit trailing spaces.
        std::fs::write(&path, "KEY=value  \nOTHER=ok").unwrap();

        let content = read_env_file(&path).unwrap();
        // The trailing-space line must be preserved exactly (file-level trim
        // only removes the surrounding newlines, not per-line spaces).
        assert!(
            content.contains("KEY=value  "),
            "trailing spaces on a line must be preserved: {content:?}"
        );
        assert!(
            content.contains("OTHER=ok"),
            "other lines must survive unchanged: {content:?}"
        );
    }

    /// Leading spaces on a line are preserved verbatim — this is a documented footgun:
    /// `  KEY=value` produces a key that starts with spaces, which will NOT match any
    /// normally-exported shell variable.  The test documents this behavior so operators
    /// know to avoid leading spaces in env files.
    ///
    /// Note: `.trim()` strips file-level leading/trailing whitespace, but NOT per-line
    /// interior spaces.  A line in the middle of the file that starts with spaces will
    /// have those spaces preserved.
    #[test]
    fn test_read_env_file_leading_spaces_preserved_footgun() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("global.env");
        // Put NORMAL= first so the file doesn't start with spaces (which file-level
        // trim() would strip).  The indented line appears in the middle.
        std::fs::write(&path, "NORMAL=ok\n  INDENTED_KEY=value").unwrap();

        let content = read_env_file(&path).unwrap();

        // The interior leading-space line is preserved verbatim — the key "  INDENTED_KEY"
        // is NOT the same as "INDENTED_KEY" and will not match exported shell variables.
        // This is the documented footgun: leading spaces are not stripped per-line.
        assert!(
            content.contains("  INDENTED_KEY=value"),
            "leading spaces on an interior line must be preserved (footgun): {content:?}"
        );
        assert!(
            content.contains("NORMAL=ok"),
            "normal lines must be unaffected: {content:?}"
        );
    }

    // ── #243: env_var_names ───────────────────────────────────────────────────

    /// Names are returned sorted alphabetically.
    #[test]
    fn test_env_var_names_sorted() {
        let content = "ZEBRA=1\nAPPLE=2\nMIDDLE=3";
        let names = env_var_names(content);
        assert_eq!(names, vec!["APPLE", "MIDDLE", "ZEBRA"]);
    }

    /// Comment lines and blank lines are skipped.
    #[test]
    fn test_env_var_names_skips_comments_and_blanks() {
        let content = "# This is a comment\n\nKEY_A=value\n# another comment\nKEY_B=value2";
        let names = env_var_names(content);
        assert_eq!(names, vec!["KEY_A", "KEY_B"]);
    }

    /// Only the portion before the first `=` is returned as the key.
    #[test]
    fn test_env_var_names_key_before_first_equals() {
        let content = "COMPLEX=val=with=equals";
        let names = env_var_names(content);
        assert_eq!(names, vec!["COMPLEX"]);
    }

    /// Lines without `=` (e.g. headers without assignment) are skipped.
    #[test]
    fn test_env_var_names_skips_lines_without_equals() {
        let content = "VALID=ok\nNO_EQUALS_HERE\nANOTHER=good";
        let names = env_var_names(content);
        assert_eq!(names, vec!["ANOTHER", "VALID"]);
    }

    /// Duplicate keys appear only once in the output.
    #[test]
    fn test_env_var_names_deduplicates() {
        let content = "KEY=first\nKEY=second";
        let names = env_var_names(content);
        assert_eq!(names, vec!["KEY"]);
    }

    /// Empty content returns an empty list.
    #[test]
    fn test_env_var_names_empty_content() {
        let names = env_var_names("");
        assert!(names.is_empty());
    }

    /// Full merge_env output: names extracted correctly and sorted.
    #[test]
    fn test_env_var_names_from_merged_output() {
        let dir = tempfile::tempdir().unwrap();
        let global = dir.path().join("global.env");
        let node = dir.path().join("node.env");
        let project = dir.path().join("project.env");
        std::fs::write(&global, "GLOBAL_VAR=hello").unwrap();
        std::fs::write(&node, "NODE_VAR=world").unwrap();
        std::fs::write(&project, "PROJECT_VAR=foo").unwrap();

        let merged = merge_env(Some(&global), Some(&node), Some(&project), "/opt/myapp").unwrap();
        let names = env_var_names(&merged);

        // Must contain all four keys (including the injected PROJECT_BASE_PATH)
        assert!(names.contains(&"GLOBAL_VAR".to_string()));
        assert!(names.contains(&"NODE_VAR".to_string()));
        assert!(names.contains(&"PROJECT_BASE_PATH".to_string()));
        assert!(names.contains(&"PROJECT_VAR".to_string()));

        // Must be sorted
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted, "env_var_names must return sorted output");
    }
}
