//! Global/node/project `.env` merging + `PROJECT_BASE_PATH` injection.
//!
//! All functions are synchronous — they perform local filesystem reads and
//! pure string operations, so no async is needed.

use std::io;
use std::path::Path;

use crate::error::DeployError;

const GLOBAL_HEADER: &str = "# Global environment variables";
const NODE_HEADER: &str = "# Node-specific environment variables";
const PROJECT_PATH_HEADER: &str = "# Project deployment path (from deploy.json)";
const PROJECT_HEADER: &str = "# Project-specific environment variables";

/// Read an env file, distinguishing "does not exist" (silent OK) from
/// "exists but unreadable" (returns `Err` with the underlying IO error).
///
/// # Line-whitespace contract
///
/// File-level leading and trailing whitespace (including newlines) is stripped
/// with `.trim()` before returning.  Individual lines are returned **verbatim**
/// — per-line trailing or leading spaces are **not** removed.
///
/// This is a deliberate exception to the project's line-ending rule
/// (`CLAUDE.md`, *Whitespace Belongs To The Data*), which would otherwise say
/// to remove one line ending and nothing else.  The exception is safe because
/// of what a `.env` file means rather than what it contains:
///
/// - The only value the file-level trim can reach is the **last line's**
///   trailing whitespace, and only when that line is an unquoted assignment.
///   Compose's own dotenv parser strips trailing whitespace from an unquoted
///   value, so `FOO=bar ` and `FOO=bar` already name the same value downstream
///   — trimming here does not change what the deployed service sees.
/// - A value that genuinely needs its whitespace is written quoted
///   (`FOO="bar "`), which puts the whitespace inside the quotes and the quote
///   at end-of-line.  The trim cannot reach it.
///
/// The merge concatenates these fragments under generated headers, so the trim
/// is also what keeps blank lines from accumulating between sections on every
/// round-trip.
fn read_env_file(path: &Path) -> Result<String, io::Error> {
    match std::fs::read_to_string(path) {
        Ok(content) => Ok(content.trim().to_string()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e),
    }
}

/// Strip any `PROJECT_BASE_PATH` assignment lines from user-supplied env
/// content.
///
/// A line is treated as a `PROJECT_BASE_PATH` assignment when, after trimming
/// leading whitespace and an optional `export ` prefix, it starts with the
/// literal string `PROJECT_BASE_PATH` followed immediately by optional
/// whitespace and `=`.
///
/// The check uses a prefix-boundary comparison so `PROJECT_BASE_PATH_EXTRA=x`
/// is **not** stripped — only the canonical variable name is matched.
///
/// All other lines are returned verbatim.
fn strip_project_base_path(content: &str) -> String {
    content
        .lines()
        .filter(|line| {
            // Trim leading whitespace, then strip an optional `export ` prefix.
            let stripped = line.trim_start();
            let stripped = stripped.strip_prefix("export ").unwrap_or(stripped);
            let stripped = stripped.trim_start(); // spaces after `export`
            // The line is a PROJECT_BASE_PATH assignment if the remaining text
            // starts with `PROJECT_BASE_PATH` and the very next non-space char
            // is `=`.
            if let Some(rest) = stripped.strip_prefix("PROJECT_BASE_PATH") {
                // Ensure the boundary: next char (after optional spaces) must
                // be `=`, not more identifier chars (e.g. `_EXTRA`).
                let next = rest.trim_start_matches(' ');
                if next.starts_with('=') {
                    // This is a PROJECT_BASE_PATH assignment — drop it.
                    return false;
                }
            }
            true
        })
        .collect::<Vec<&str>>()
        .join("\n")
}

/// Validate that a `PROJECT_BASE_PATH` value is safe to embed in a `.env`
/// file.  Newlines, `=`, and null bytes would either corrupt the file or
/// inject extra variable definitions.
fn validate_project_base_path(path: &str) -> Result<(), DeployError> {
    if path.contains('\n') || path.contains('\r') {
        return Err(DeployError::Validation(
            "PROJECT_BASE_PATH must not contain newline characters".into(),
        ));
    }
    if path.contains('=') {
        return Err(DeployError::Validation(
            "PROJECT_BASE_PATH must not contain '=' characters".into(),
        ));
    }
    if path.contains('\0') {
        return Err(DeployError::Validation(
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
            // Only process lines that contain `=`.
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

/// Merge global, node, and project env files together with an injected
/// `PROJECT_BASE_PATH` line.
///
/// The output is a multi-section `.env` file with labeled headers in the
/// order: global → node → project → PROJECT_BASE_PATH.  The injected
/// `PROJECT_BASE_PATH` is placed **last** so it wins in any last-definition-
/// wins parser (shell `source`, docker-compose `--env-file`, etc.).
///
/// Additionally, any `PROJECT_BASE_PATH` assignment found in the
/// user-supplied sections (global, node, or project) is stripped before
/// inclusion.  This makes the injected value authoritative regardless of
/// section order and regardless of what the user's .env files contain.
///
/// Returns `Err` if any provided file exists but cannot be read, or if
/// `project_path` contains characters that would corrupt the output.
pub fn merge_env(
    global_env: Option<&Path>,
    node_env: Option<&Path>,
    project_env: Option<&Path>,
    project_path: &str,
) -> Result<String, DeployError> {
    validate_project_base_path(project_path)?;

    let mut sections: Vec<String> = Vec::new();

    if let Some(path) = global_env {
        match read_env_file(path) {
            Ok(content) if !content.is_empty() => {
                let sanitized = strip_project_base_path(&content);
                if !sanitized.is_empty() {
                    sections.push(format!("{GLOBAL_HEADER}\n{sanitized}"));
                }
            }
            Ok(_) => {}
            Err(e) => {
                return Err(DeployError::Io(e));
            }
        }
    }

    if let Some(path) = node_env {
        match read_env_file(path) {
            Ok(content) if !content.is_empty() => {
                let sanitized = strip_project_base_path(&content);
                if !sanitized.is_empty() {
                    sections.push(format!("{NODE_HEADER}\n{sanitized}"));
                }
            }
            Ok(_) => {}
            Err(e) => {
                return Err(DeployError::Io(e));
            }
        }
    }

    if let Some(path) = project_env {
        match read_env_file(path) {
            Ok(content) if !content.is_empty() => {
                let sanitized = strip_project_base_path(&content);
                if !sanitized.is_empty() {
                    sections.push(format!("{PROJECT_HEADER}\n{sanitized}"));
                }
            }
            Ok(_) => {}
            Err(e) => {
                return Err(DeployError::Io(e));
            }
        }
    }

    // Injected PROJECT_BASE_PATH is always last so it is authoritative in any
    // last-definition-wins parser.
    sections.push(format!(
        "{PROJECT_PATH_HEADER}\nPROJECT_BASE_PATH={project_path}"
    ));

    Ok(sections.join("\n\n"))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod prop_tests {
    use super::*;
    use proptest::prelude::*;

    fn valid_path_strategy() -> impl Strategy<Value = String> {
        "[a-zA-Z0-9/_\\-.]{1,64}".prop_map(|s| format!("/{s}"))
    }

    fn env_line_strategy() -> impl Strategy<Value = String> {
        "[A-Z_][A-Z0-9_]{0,15}=[a-zA-Z0-9_\\-/\\.@:]{1,32}"
    }

    proptest! {
        #[test]
        fn prop_project_base_path_always_present(path in valid_path_strategy()) {
            let result = merge_env(None, None, None, &path)
                .expect("valid path must not fail");
            prop_assert!(
                result.contains(&format!("PROJECT_BASE_PATH={path}")),
                "PROJECT_BASE_PATH missing for path={path:?}; output={result:?}"
            );
        }

        #[test]
        fn prop_newline_in_path_always_rejected(
            prefix in "[a-z/]{1,16}",
            suffix in "[a-z/]{1,16}"
        ) {
            let path = format!("{prefix}\n{suffix}");
            let result = merge_env(None, None, None, &path);
            prop_assert!(result.is_err(), "path with \\n must be rejected");
        }

        #[test]
        fn prop_equals_in_path_always_rejected(
            prefix in "[a-z/]{1,16}",
            suffix in "[a-z/]{1,16}"
        ) {
            let path = format!("{prefix}={suffix}");
            let result = merge_env(None, None, None, &path);
            prop_assert!(result.is_err(), "path with '=' must be rejected");
        }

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

        #[test]
        fn prop_project_section_after_global_section(
            key in "[A-Z_][A-Z0-9_]{0,15}",
            global_suffix in "[a-f0-9]{8}",
            project_suffix in "[a-f0-9]{8}"
        ) {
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
        assert!(!result.contains("# Global environment variables"));
        assert!(result.contains("PROJECT_BASE_PATH=/opt/myapp"));
    }

    #[test]
    fn test_merge_empty_files() {
        let dir = tempfile::tempdir().unwrap();
        let global = dir.path().join("global.env");
        std::fs::write(&global, "").unwrap();

        let result = merge_env(Some(&global), None, None, "/opt/myapp").unwrap();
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
    fn test_merge_section_ordering_global_before_node_before_project_before_path() {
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
        let path_pos = result
            .find("# Project deployment path (from deploy.json)")
            .unwrap();
        assert!(global_pos < node_pos);
        assert!(node_pos < project_pos);
        // The injected PROJECT_BASE_PATH section must come LAST.
        assert!(
            project_pos < path_pos,
            "injected path section must follow all user sections; \
             project_pos={project_pos} path_pos={path_pos}"
        );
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
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();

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
        let dir = tempfile::tempdir().unwrap();
        let global = dir.path().join("global.env");
        std::fs::write(&global, "GLOBAL_VAR=hello").unwrap();
        std::fs::set_permissions(&global, std::fs::Permissions::from_mode(0o000)).unwrap();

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

    #[test]
    fn test_env_value_with_equals_sign() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("project.env");
        std::fs::write(&project, "KEY=VAL=WITH=EQUALS").unwrap();

        let result = merge_env(None, None, Some(&project), "/opt/app").unwrap();
        assert!(
            result.contains("KEY=VAL=WITH=EQUALS"),
            "value with `=` should be preserved literally: {result}"
        );
    }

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
        assert!(
            !result.contains("KEY=\"value with spaces\""),
            "merger must not add double-quotes: {result}"
        );
    }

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

    #[test]
    fn test_env_merger_precedence_with_special_chars_in_keys() {
        let dir = tempfile::tempdir().unwrap();
        let global = dir.path().join("global.env");
        let project = dir.path().join("project.env");
        std::fs::write(&global, "DB_HOST_1=global-db").unwrap();
        std::fs::write(&project, "DB_HOST_1=project-db").unwrap();

        let result = merge_env(Some(&global), None, Some(&project), "/opt/app").unwrap();

        assert!(result.contains("DB_HOST_1=global-db"));
        assert!(result.contains("DB_HOST_1=project-db"));

        let global_pos = result.find("DB_HOST_1=global-db").unwrap();
        let project_pos = result.find("DB_HOST_1=project-db").unwrap();
        assert!(
            project_pos > global_pos,
            "project override must appear after global entry: {result}"
        );
    }

    #[test]
    fn test_project_base_path_with_newline_rejected_propagates() {
        let result = merge_env(None, None, None, "/opt/my\napp");
        assert!(result.is_err());
        let msg = result.unwrap_err().to_string();
        assert!(
            msg.contains("newline") || msg.contains("PROJECT_BASE_PATH"),
            "error message should describe the problem: {msg}"
        );
    }

    #[test]
    fn test_read_env_file_trailing_spaces_preserved() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("project.env");
        std::fs::write(&path, "KEY=value  \nOTHER=ok").unwrap();

        let content = read_env_file(&path).unwrap();
        assert!(
            content.contains("KEY=value  "),
            "trailing spaces on a line must be preserved: {content:?}"
        );
        assert!(
            content.contains("OTHER=ok"),
            "other lines must survive unchanged: {content:?}"
        );
    }

    #[test]
    fn test_read_env_file_leading_spaces_preserved_footgun() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("global.env");
        std::fs::write(&path, "NORMAL=ok\n  INDENTED_KEY=value").unwrap();

        let content = read_env_file(&path).unwrap();
        assert!(
            content.contains("  INDENTED_KEY=value"),
            "leading spaces on an interior line must be preserved (footgun): {content:?}"
        );
        assert!(
            content.contains("NORMAL=ok"),
            "normal lines must be unaffected: {content:?}"
        );
    }

    // ── env_var_names ─────────────────────────────────────────────────────────

    #[test]
    fn test_env_var_names_sorted() {
        let content = "ZEBRA=1\nAPPLE=2\nMIDDLE=3";
        let names = env_var_names(content);
        assert_eq!(names, vec!["APPLE", "MIDDLE", "ZEBRA"]);
    }

    #[test]
    fn test_env_var_names_skips_comments_and_blanks() {
        let content = "# This is a comment\n\nKEY_A=value\n# another comment\nKEY_B=value2";
        let names = env_var_names(content);
        assert_eq!(names, vec!["KEY_A", "KEY_B"]);
    }

    #[test]
    fn test_env_var_names_key_before_first_equals() {
        let content = "COMPLEX=val=with=equals";
        let names = env_var_names(content);
        assert_eq!(names, vec!["COMPLEX"]);
    }

    #[test]
    fn test_env_var_names_skips_lines_without_equals() {
        let content = "VALID=ok\nNO_EQUALS_HERE\nANOTHER=good";
        let names = env_var_names(content);
        assert_eq!(names, vec!["ANOTHER", "VALID"]);
    }

    #[test]
    fn test_env_var_names_deduplicates() {
        let content = "KEY=first\nKEY=second";
        let names = env_var_names(content);
        assert_eq!(names, vec!["KEY"]);
    }

    #[test]
    fn test_env_var_names_empty_content() {
        let names = env_var_names("");
        assert!(names.is_empty());
    }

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

        assert!(names.contains(&"GLOBAL_VAR".to_string()));
        assert!(names.contains(&"NODE_VAR".to_string()));
        assert!(names.contains(&"PROJECT_BASE_PATH".to_string()));
        assert!(names.contains(&"PROJECT_VAR".to_string()));

        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted, "env_var_names must return sorted output");
    }

    // ── Security: PROJECT_BASE_PATH injection prevention ──────────────────────

    /// (a) A plain `PROJECT_BASE_PATH=/evil` in the project .env must be
    /// stripped; the only definition in the merged output must be the injected
    /// canonical value.
    #[test]
    fn test_project_env_cannot_override_project_base_path() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("project.env");
        std::fs::write(&project, "PROJECT_BASE_PATH=/evil\nOTHER_VAR=ok").unwrap();

        let result = merge_env(None, None, Some(&project), "/safe/path").unwrap();

        // Must contain the injected value exactly once.
        let count = result.matches("PROJECT_BASE_PATH=").count();
        assert_eq!(
            count, 1,
            "expected exactly one PROJECT_BASE_PATH= in merged output; got {count}: {result:?}"
        );
        assert!(
            result.contains("PROJECT_BASE_PATH=/safe/path"),
            "injected value must be present: {result:?}"
        );
        assert!(
            !result.contains("PROJECT_BASE_PATH=/evil"),
            "attacker value must have been stripped: {result:?}"
        );
        // Unrelated var must survive.
        assert!(
            result.contains("OTHER_VAR=ok"),
            "benign var must pass through: {result:?}"
        );
    }

    /// (b) `export PROJECT_BASE_PATH=/evil` and leading-whitespace variants are
    /// also stripped.
    #[test]
    fn test_export_and_indented_project_base_path_stripped() {
        let dir = tempfile::tempdir().unwrap();
        let global = dir.path().join("global.env");
        let node = dir.path().join("node.env");
        let project = dir.path().join("project.env");

        std::fs::write(&global, "export PROJECT_BASE_PATH=/from-global\nG=1").unwrap();
        std::fs::write(&node, "  PROJECT_BASE_PATH=/from-node\nN=1").unwrap();
        std::fs::write(&project, "  export PROJECT_BASE_PATH=/from-project\nP=1").unwrap();

        let result = merge_env(
            Some(&global),
            Some(&node),
            Some(&project),
            "/canonical/path",
        )
        .unwrap();

        let count = result.matches("PROJECT_BASE_PATH=").count();
        assert_eq!(
            count, 1,
            "all user-supplied PROJECT_BASE_PATH lines must be stripped; \
             found {count} occurrences: {result:?}"
        );
        assert!(
            result.contains("PROJECT_BASE_PATH=/canonical/path"),
            "canonical value must be present: {result:?}"
        );
        // Benign vars must survive.
        assert!(result.contains("G=1"), "G=1 must survive: {result:?}");
        assert!(result.contains("N=1"), "N=1 must survive: {result:?}");
        assert!(result.contains("P=1"), "P=1 must survive: {result:?}");
    }

    /// (c) `PROJECT_BASE_PATH_EXTRA=x` (prefix-boundary) must NOT be stripped.
    #[test]
    fn test_project_base_path_extra_not_stripped() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("project.env");
        std::fs::write(&project, "PROJECT_BASE_PATH_EXTRA=keep-me\nOTHER=ok").unwrap();

        let result = merge_env(None, None, Some(&project), "/safe/path").unwrap();

        assert!(
            result.contains("PROJECT_BASE_PATH_EXTRA=keep-me"),
            "prefix-only match must NOT be stripped: {result:?}"
        );
    }

    /// (d) Normal project vars pass through untouched.
    #[test]
    fn test_normal_project_vars_pass_through() {
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("project.env");
        std::fs::write(&project, "APP_PORT=8080\nDB_HOST=localhost\nDEBUG=true").unwrap();

        let result = merge_env(None, None, Some(&project), "/opt/app").unwrap();

        assert!(
            result.contains("APP_PORT=8080"),
            "APP_PORT must pass through: {result:?}"
        );
        assert!(
            result.contains("DB_HOST=localhost"),
            "DB_HOST must pass through: {result:?}"
        );
        assert!(
            result.contains("DEBUG=true"),
            "DEBUG must pass through: {result:?}"
        );
    }

    /// The injected PROJECT_BASE_PATH section must be the LAST section in the
    /// merged output (defense-in-depth ordering).
    #[test]
    fn test_injected_project_base_path_is_last_section() {
        let dir = tempfile::tempdir().unwrap();
        let global = dir.path().join("global.env");
        let node = dir.path().join("node.env");
        let project = dir.path().join("project.env");
        std::fs::write(&global, "G=1").unwrap();
        std::fs::write(&node, "N=1").unwrap();
        std::fs::write(&project, "P=1").unwrap();

        let result = merge_env(Some(&global), Some(&node), Some(&project), "/opt/app").unwrap();

        let path_section_pos = result
            .find("# Project deployment path (from deploy.json)")
            .expect("path section header must be present");
        let project_section_pos = result
            .find("# Project-specific environment variables")
            .expect("project section header must be present");

        assert!(
            path_section_pos > project_section_pos,
            "injected path section must appear after project section; \
             path_pos={path_section_pos} project_pos={project_section_pos}: {result:?}"
        );
    }
}
